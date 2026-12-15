//! Confinement progressif L1 -> L4.
//!
//! L1 : isolement perimetrique d'une IP (blocage firewall + deviation honeypot).
//! L2 : confinement applicatif (arret du processus + blocage reseau du binaire).
//! L3 : confinement de segment (coupure de la zone DMZ + verrouillage sortant).
//! L4 : kill-switch total (firewall entrant/sortant bloques + cartes desactivees).
//!
//! regles : `dry_run` par defaut, privileges administrateur exiges, cibles
//! protegees refusees, adresses IP validees avant toute interpolation
//! PowerShell.

use crate::alerts;
use crate::sysops::{
    append_journal, is_admin, is_safe_address, journal_path, protected_path, protected_process,
    run_powershell,
};

#[derive(Clone, Debug, Default)]
pub struct LevelRequest {
    pub level: u8,
    pub target_ip: Option<String>,
    pub target_pid: Option<u32>,
    pub exe_path: Option<String>,
    pub reason: String,
}

#[derive(Clone, Debug)]
pub struct LevelOutcome {
    pub ok: bool,
    pub detail: String,
    pub commands: Vec<String>,
}

fn sanitize_path(value: &str) -> String {
    value.replace('\'', "").replace('"', "")
}

pub fn execute_level(request: &LevelRequest, dry_run: bool, require_admin: bool) -> LevelOutcome {
    let mut commands: Vec<String> = Vec::new();

    let mut push = |script: String| {
        commands.push(script.clone());
        script
    };

    match request.level {
        1 => {
            let ip = request.target_ip.clone().unwrap_or_default();
            if !is_safe_address(&ip) {
                return LevelOutcome {
                    ok: false,
                    detail: format!("adresse refusee: {}", ip),
                    commands,
                };
            }
            let rule = format!("SOAR-AutoDef-L1-{}", ip.replace('.', "_").replace(':', "_"));
            push(format!(
                "New-NetFirewallRule -DisplayName '{}' -Direction Inbound -RemoteAddress '{}' -Action Block -Profile Any | Out-Null",
                rule, ip
            ));
            push(format!(
                "netsh interface portproxy add v4tov4 listenport=8080 listenaddress={} connectport=8899 connectaddress=127.0.0.1",
                ip
            ));
        }
        2 => {
            if let Some(pid) = request.target_pid {
                push(format!("Stop-Process -Id {} -Force -ErrorAction SilentlyContinue", pid));
            }
            if let Some(path) = request.exe_path.clone() {
                if protected_path(&path) {
                    return LevelOutcome {
                        ok: false,
                        detail: format!("chemin protege: {}", path),
                        commands,
                    };
                }
                let safe = sanitize_path(&path);
                let pid = request.target_pid.unwrap_or(0);
                push(format!(
                    "New-NetFirewallRule -DisplayName 'SOAR-AutoDef-L2-{}' -Direction Outbound -Program '{}' -Action Block -Profile Any | Out-Null",
                    pid, safe
                ));
            }
        }
        3 => {
            alerts::trigger_local_alert(3, &request.reason);
            push(
                "Disable-NetAdapter -Name 'vEthernet (SwarmDMZ)' -Confirm:$false -ErrorAction SilentlyContinue"
                    .to_string(),
            );
            push(
                "Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Block -ErrorAction Stop"
                    .to_string(),
            );
        }
        4 => {
            alerts::trigger_local_alert(4, &request.reason);
            push(
                "Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultInboundAction Block -DefaultOutboundAction Block -ErrorAction Stop"
                    .to_string(),
            );
            push(
                "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'Loopback' } | Disable-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue"
                    .to_string(),
            );
        }
        _ => {
            return LevelOutcome {
                ok: false,
                detail: format!("niveau inconnu: {}", request.level),
                commands,
            }
        }
    }

    if request.level == 2 {
        if let Some(pid) = request.target_pid {
            let _ = pid;
        }
    }

    if dry_run {
        let detail = format!("dry-run: {} commande(s) simulee(s)", commands.len());
        return LevelOutcome {
            ok: true,
            detail,
            commands,
        };
    }

    if require_admin && !is_admin() {
        return LevelOutcome {
            ok: false,
            detail: "privileges administrateur requis".to_string(),
            commands,
        };
    }

    let mut details: Vec<String> = Vec::new();
    let mut ok = true;
    for script in &commands {
        let (done, detail) = run_powershell(script);
        if !done {
            ok = false;
        }
        if !detail.is_empty() {
            details.push(detail);
        }
    }

    let outcome = LevelOutcome {
        ok,
        detail: details.join(" | "),
        commands: commands.clone(),
    };

    let entry = format!(
        "{{\"ts\":{},\"level\":L{},\"target_ip\":\"{}\",\"target_pid\":{},\"ok\":{},\"dry_run\":false,\"detail\":\"{}\"}}",
        crate::now_ts(),
        request.level,
        request.target_ip.clone().unwrap_or_default().replace('"', "'"),
        request.target_pid.map(|pid| pid.to_string()).unwrap_or_else(|| "null".to_string()),
        outcome.ok,
        outcome.detail.replace('"', "'")
    );
    let _ = journal_path();
    append_journal(&entry);

    outcome
}

/// Verifie qu'un nom de processus est protege (liste de confiance).
pub fn is_protected_process_name(name: &str) -> bool {
    protected_process(name)
}
