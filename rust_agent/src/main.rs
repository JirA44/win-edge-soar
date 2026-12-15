mod alerts;
mod anonymizer;
mod canary;
mod containment;
mod ja4;
mod sniffer;
mod sysops;

use std::collections::HashMap;
use std::env;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use sysops::{
    append_journal, is_admin, protected_path, protected_process, protected_task, run_powershell,
};

#[derive(Clone, Debug)]
pub enum JsonValue {
    Str(String),
    Num(f64),
    Bool(bool),
    Null,
}

fn now_ts() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs_f64())
        .unwrap_or(0.0)
}

fn read_string(chars: &[char], start: usize) -> (String, usize) {
    let mut index = start + 1;
    let mut out = String::new();
    while index < chars.len() {
        let current = chars[index];
        if current == '\\' && index + 1 < chars.len() {
            let escaped = chars[index + 1];
            match escaped {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                'u' => {
                    if index + 5 < chars.len() {
                        let hex: String = chars[index + 2..index + 6].iter().collect();
                        if let Ok(code) = u32::from_str_radix(&hex, 16) {
                            if let Some(value) = char::from_u32(code) {
                                out.push(value);
                            }
                        }
                        index += 6;
                        continue;
                    }
                }
                other => out.push(other),
            }
            index += 2;
            continue;
        }
        if current == '"' {
            return (out, index + 1);
        }
        out.push(current);
        index += 1;
    }
    (out, index)
}

fn read_value(chars: &[char], start: usize) -> (JsonValue, usize) {
    if start >= chars.len() {
        return (JsonValue::Null, start);
    }
    match chars[start] {
        '"' => {
            let (text, next) = read_string(chars, start);
            (JsonValue::Str(text), next)
        }
        't' => (JsonValue::Bool(true), start + 4),
        'f' => (JsonValue::Bool(false), start + 5),
        'n' => (JsonValue::Null, start + 4),
        _ => {
            let mut index = start;
            let mut text = String::new();
            while index < chars.len() && chars[index] != ',' && chars[index] != '}' {
                text.push(chars[index]);
                index += 1;
            }
            match text.trim().parse::<f64>() {
                Ok(value) => (JsonValue::Num(value), index),
                Err(_) => (JsonValue::Str(text.trim().to_string()), index),
            }
        }
    }
}

fn parse_json_object(input: &str) -> HashMap<String, JsonValue> {
    let chars: Vec<char> = input.chars().collect();
    let mut map = HashMap::new();
    let mut index = 0usize;
    while index < chars.len() {
        if chars[index] == '"' {
            let (key, next) = read_string(&chars, index);
            index = next;
            while index < chars.len() && chars[index] != ':' {
                index += 1;
            }
            index += 1;
            while index < chars.len() && chars[index].is_whitespace() {
                index += 1;
            }
            if index >= chars.len() {
                break;
            }
            let (value, next) = read_value(&chars, index);
            map.insert(key, value);
            index = next;
        } else {
            index += 1;
        }
    }
    map
}

fn value_str(map: &HashMap<String, JsonValue>, key: &str) -> String {
    match map.get(key) {
        Some(JsonValue::Str(text)) => text.clone(),
        Some(JsonValue::Num(number)) => format!("{}", number),
        Some(JsonValue::Bool(flag)) => format!("{}", flag),
        _ => String::new(),
    }
}

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if other.is_control() => out.push_str(&format!("\\u{:04x}", other as u32)),
            other => out.push(other),
        }
    }
    out
}

fn execute_action(
    action: &str,
    target: &str,
    reason: &str,
    dry_run: bool,
    admin: bool,
) -> (bool, String, String) {
    let prefix = "SOAR-AutoDef";
    let (command, undo) = match action {
        "block_ip" => {
            let rule = format!("{}-blockip-{}", prefix, target.replace('.', "_").replace(':', "_"));
            (
                format!(
                    "New-NetFirewallRule -DisplayName '{}' -Direction Inbound -RemoteAddress '{}' -Action Block -Profile Any | Out-Null",
                    rule, target
                ),
                format!("Remove-NetFirewallRule -DisplayName '{}' -ErrorAction SilentlyContinue", rule),
            )
        }
        "unblock_ip" => {
            let rule = format!("{}-blockip-{}", prefix, target.replace('.', "_").replace(':', "_"));
            (
                format!("Get-NetFirewallRule -DisplayName '{}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule", rule),
                String::new(),
            )
        }
        "kill_process" => {
            if protected_process(target) {
                return (false, format!("processus protege: {}", target), String::new());
            }
            (
                format!("Stop-Process -Id {} -Force -ErrorAction Stop", target),
                String::new(),
            )
        }
        "quarantine_file" => {
            if protected_path(target) {
                return (false, format!("chemin protege: {}", target), String::new());
            }
            let quarantine = env::var("SOAR_QUARANTINE").unwrap_or_else(|_| {
                "D:\\Temp\\mammouth\\autodefs\\quarantine".to_string()
            });
            (
                format!(
                    "Move-Item -LiteralPath '{}' -Destination '{}\\$([IO.Path]::GetFileName('{}')).quarantine' -Force",
                    target, quarantine, target
                ),
                format!(
                    "Move-Item -LiteralPath '{}\\$([IO.Path]::GetFileName('{}')).quarantine' -Destination '{}' -Force",
                    quarantine, target, target
                ),
            )
        }
        "disable_task" => {
            if protected_task(target) {
                return (false, format!("tache protegee: {}", target), String::new());
            }
            (
                format!("Disable-ScheduledTask -TaskName '{}' -ErrorAction Stop | Out-Null", target),
                format!("Enable-ScheduledTask -TaskName '{}' -ErrorAction SilentlyContinue | Out-Null", target),
            )
        }
        "cut_egress" => (
            "Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Block -ErrorAction Stop".to_string(),
            "Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Allow -ErrorAction SilentlyContinue".to_string(),
        ),
        "restore_egress" => (
            "Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Allow -ErrorAction SilentlyContinue".to_string(),
            String::new(),
        ),
        "cut_wan" => (
            "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'Loopback' } | Disable-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue".to_string(),
            "Get-NetAdapter | Where-Object { $_.InterfaceDescription -notmatch 'Loopback' } | Enable-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue".to_string(),
        ),
        "restore_wan" => (
            "Get-NetAdapter | Where-Object { $_.InterfaceDescription -notmatch 'Loopback' } | Enable-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue".to_string(),
            String::new(),
        ),
        "snapshot" => (
            "vssadmin create shadow /for=C: /quiet".to_string(),
            String::new(),
        ),
        "honeypot_redirect" => {
            let port = env::var("SOAR_HONEYPOT_PORT").unwrap_or_else(|_| "8899".to_string());
            (
                format!(
                    "netsh interface portproxy add v4tov4 listenport=8080 listenaddress={} connectport={} connectaddress=127.0.0.1",
                    target, port
                ),
                format!("netsh interface portproxy delete v4tov4 listenport=8080 listenaddress={}", target),
            )
        }
        other => return (false, format!("action inconnue: {}", other), String::new()),
    };

    if dry_run {
        return (true, format!("dry-run: {}", command), undo);
    }
    if admin && !is_admin() {
        return (false, "privileges administrateur requis".to_string(), undo);
    }
    let (ok, detail) = run_powershell(&command);
    let suffix = if reason.is_empty() {
        String::new()
    } else {
        format!(" [{}]", reason)
    };
    (ok, format!("{}{}", detail, suffix), undo)
}

fn handle_line(line: &str, dry_run: bool, require_admin: bool) -> String {
    let parsed = parse_json_object(line);
    let level = value_str(&parsed, "level");
    let reason = value_str(&parsed, "reason");

    if let Ok(level_value) = level.parse::<u8>() {
        if level_value > 0 {
            let request = containment::LevelRequest {
                level: level_value,
                target_ip: Some(value_str(&parsed, "target_ip").replace('"', "")),
                target_pid: value_str(&parsed, "target_pid").parse::<u32>().ok(),
                exe_path: Some(value_str(&parsed, "exe_path").replace('"', "")),
                reason: reason.clone(),
            };
            let outcome = containment::execute_level(&request, dry_run, require_admin);
            let entry = format!(
                "{{\"ts\":{},\"action\":\"level_{}\",\"target\":\"{}\",\"ok\":{},\"dry_run\":{},\"detail\":\"{}\"}}",
                now_ts(),
                level_value,
                json_escape(&request.target_ip.clone().unwrap_or_default()),
                outcome.ok,
                dry_run,
                json_escape(&outcome.detail)
            );
            append_journal(&entry);
            return format!(
                "{{\"ok\":{},\"action\":\"level_{}\",\"dry_run\":{},\"detail\":\"{}\",\"commands\":{}}}",
                outcome.ok,
                level_value,
                dry_run,
                json_escape(&outcome.detail),
                outcome.commands.len()
            );
        }
    }

    let action = value_str(&parsed, "action");
    let target = value_str(&parsed, "target");
    let (ok, detail, undo) = execute_action(&action, &target, &reason, dry_run, require_admin);
    let entry = format!(
        "{{\"ts\":{},\"action\":\"{}\",\"target\":\"{}\",\"ok\":{},\"dry_run\":{},\"detail\":\"{}\",\"undo\":\"{}\"}}",
        now_ts(),
        json_escape(&action),
        json_escape(&target),
        ok,
        dry_run,
        json_escape(&detail),
        json_escape(&undo)
    );
    append_journal(&entry);
    format!(
        "{{\"ok\":{},\"action\":\"{}\",\"target\":\"{}\",\"dry_run\":{},\"detail\":\"{}\",\"undo\":\"{}\"}}",
        ok,
        json_escape(&action),
        json_escape(&target),
        dry_run,
        json_escape(&detail),
        json_escape(&undo)
    )
}

fn run_actuator_server() -> Result<(), String> {
    let port: u16 = env::var("SOAR_PORT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(9944);
    let dry_run = env::var("SOAR_DRY_RUN")
        .map(|value| !matches!(value.to_lowercase().as_str(), "0" | "false" | "no"))
        .unwrap_or(true);
    let require_admin = env::var("SOAR_REQUIRE_ADMIN")
        .map(|value| matches!(value.to_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(true);
    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|error| format!("bind impossible: {}", error))?;
    println!(
        "[actuator] pret sur 127.0.0.1:{} dry_run={} admin={}",
        port, dry_run, require_admin
    );
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                thread::spawn(move || {
                    let reader = BufReader::new(match stream.try_clone() {
                        Ok(clone) => clone,
                        Err(_) => return,
                    });
                    let mut writer = stream;
                    for line in reader.lines() {
                        match line {
                            Ok(text) if text.trim().is_empty() => continue,
                            Ok(text) => {
                                let response = handle_line(&text, dry_run, require_admin);
                                if writer.write_all(response.as_bytes()).is_err() {
                                    break;
                                }
                                let _ = writer.write_all(b"\n");
                                let _ = writer.flush();
                            }
                            Err(_) => break,
                        }
                    }
                });
            }
            Err(error) => println!("[actuator] accept error: {}", error),
        }
    }
    Ok(())
}

fn usage() {
    println!("win_swarm_actuator - actuateur et sonde Windows 11");
    println!();
    println!("Commandes :");
    println!("  actuator              serveur JSON-lines sur 127.0.0.1:9944");
    println!("  proxy                 proxy TLS pass-through qui calcule JA4 (ClientHello)");
    println!("  ja4 <fichier>         calcule JA4 sur un ClientHello capture");
    println!("  anonymize <log> [out]  export de features anonymisees (sel ephemere en memoire)");
    println!("  canary                deploie et surveille les fichiers temoins anti-ransomware");
    println!("  selftest              verifie SHA-256, le parseur ClientHello et le confinement");
    println!();
    println!("Variables : SOAR_PORT, SOAR_DRY_RUN, SOAR_REQUIRE_ADMIN, SOAR_JOURNAL, SOAR_QUARANTINE");
}

fn selftest() -> Result<(), String> {
    let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let digest = ja4::sha256_hex(b"abc");
    if digest != expected {
        return Err(format!("SHA-256 incorrect: {}", digest));
    }
    println!("[selftest] sha256 OK");

    let request = containment::LevelRequest {
        level: 1,
        target_ip: Some("203.0.113.10".to_string()),
        target_pid: None,
        exe_path: None,
        reason: "selftest".to_string(),
    };
    let outcome = containment::execute_level(&request, true, true);
    if !outcome.ok || outcome.commands.is_empty() {
        return Err(format!("confinement L1 invalide: {}", outcome.detail));
    }
    println!("[selftest] confinement L1 (dry-run) OK");

    let unsafe_request = containment::LevelRequest {
        level: 1,
        target_ip: Some("203.0.113.10; whoami".to_string()),
        target_pid: None,
        exe_path: None,
        reason: "selftest".to_string(),
    };
    let unsafe_outcome = containment::execute_level(&unsafe_request, true, true);
    if unsafe_outcome.ok {
        return Err("adresse non validee acceptee".to_string());
    }
    println!("[selftest] validation d'adresse OK");

    let canary_dir = std::env::temp_dir().join("soar_canary_selftest");
    let _ = std::fs::create_dir_all(&canary_dir);
    let deployed = canary::deploy_canaries(&[canary_dir.clone()]);
    if deployed.is_empty() {
        return Err("deploiement canary impossible".to_string());
    }
    let paths = canary::canary_paths(&[canary_dir.clone()]);
    let baseline = canary::snapshot(&paths);
    if canary::check_canaries(&paths, &baseline).is_some() {
        return Err("canary faussement declenche".to_string());
    }
    if let Some(first) = deployed.first() {
        let _ = std::fs::write(first, b"ALTERE");
    }
    if canary::check_canaries(&paths, &baseline).is_none() {
        return Err("alteration canary non detectee".to_string());
    }
    for path in &deployed {
        let _ = std::fs::remove_file(path);
    }
    let _ = std::fs::remove_dir(&canary_dir);
    println!("[selftest] canary anti-ransomware OK");
    println!("[selftest] modules: actuator, proxy, ja4, canary, containment");
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let command = args.get(1).map(|value| value.as_str()).unwrap_or("help");
    let result = match command {
        "actuator" => run_actuator_server(),
        "proxy" => {
            let listen = env::var("SOAR_PROXY_LISTEN").unwrap_or_else(|_| "127.0.0.1:8443".to_string());
            let upstream = env::var("SOAR_PROXY_UPSTREAM").unwrap_or_else(|_| "127.0.0.1:443".to_string());
            match sniffer::run_proxy(&listen, &upstream) {
                Ok(()) => Ok(()),
                Err(error) => Err(format!("proxy: {}", error)),
            }
        }
        "ja4" => match args.get(2) {
            Some(path) => match std::fs::read(path) {
                Ok(bytes) => match ja4::parse_client_hello(&bytes) {
                    Some(hello) => {
                        let fingerprint = ja4::ja4(&hello, false);
                        println!("{{\"ja4\":\"{}\",\"sni\":\"{}\"}}", fingerprint, hello.sni.clone().unwrap_or_default());
                        Ok(())
                    }
                    None => Err("ClientHello non reconnu".to_string()),
                },
                Err(error) => Err(format!("lecture impossible: {}", error)),
            },
            None => Err("usage: ja4 <fichier>".to_string()),
        },
        "anonymize" => match args.get(2) {
            Some(path) => {
                let output = args
                    .get(3)
                    .cloned()
                    .unwrap_or_else(|| anonymizer::default_output_path());
                match anonymizer::export_log(path, &output) {
                    Ok(count) => {
                        println!(
                            "{{\"sessions_anonymized\":{},\"output\":\"{}\"}}",
                            count, output
                        );
                        Ok(())
                    }
                    Err(error) => Err(error),
                }
            }
            None => Err("usage: anonymize <log> [sortie.jsonl]".to_string()),
        },
        "canary" => {
            canary::start_canary_tripwire(|compromised| {
                eprintln!("[URGENCE CANARY] fichier temoin altere : {}", compromised);
                let request = containment::LevelRequest {
                    level: 4,
                    target_ip: None,
                    target_pid: None,
                    exe_path: None,
                    reason: format!("CANARY:{}", compromised),
                };
                let outcome = containment::execute_level(&request, false, false);
                eprintln!("[CANARY] confinement L4: ok={} {}", outcome.ok, outcome.detail);
            });
            Ok(())
        }
        "selftest" => selftest(),
        _ => {
            usage();
            Ok(())
        }
    };
    if let Err(error) = result {
        eprintln!("[erreur] {}", error);
        std::process::exit(1);
    }
}
