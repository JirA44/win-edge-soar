//! Operations systeme partagees : execution PowerShell, privileges, allowlists, journal.
//!
//! Toutes les commandes destructives passent par `run_powershell` et sont
//! refusees si `SOAR_DRY_RUN` est actif ou si les privileges administrateur
//! manquent.

use std::env;
use std::fs::OpenOptions;
use std::io::Write;
use std::process::Command;

pub fn is_admin() -> bool {
    Command::new("cmd")
        .args(["/C", "net session >NUL 2>&1"])
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

pub fn run_powershell(script: &str) -> (bool, String) {
    match Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
    {
        Ok(output) => {
            let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if output.status.success() {
                (true, text)
            } else {
                (
                    false,
                    String::from_utf8_lossy(&output.stderr).trim().to_string(),
                )
            }
        }
        Err(error) => (false, format!("erreur: {}", error)),
    }
}

pub const PROTECTED_PROCESSES: [&str; 18] = [
    "system",
    "explorer.exe",
    "services.exe",
    "lsass.exe",
    "wininit.exe",
    "csrss.exe",
    "winlogon.exe",
    "svchost.exe",
    "msmpeng.exe",
    "securityhealthservice.exe",
    "python.exe",
    "pythonw.exe",
    "ollama.exe",
    "node.exe",
    "git.exe",
    "gitea.exe",
    "postgres.exe",
    "defender.exe",
];

pub const PROTECTED_TASK_PREFIXES: [&str; 10] = [
    "Microsoft",
    "OneDrive",
    "GoogleUpdate",
    "Adobe",
    "SecurityGuard",
    "MasterCLI",
    "SUPA",
    "WindowsDefender",
    "Ollama",
    "SwarmDefense",
];

pub const PROTECTED_PATHS: [&str; 6] = [
    "c:\\windows",
    "c:\\program files",
    "c:\\program files (x86)",
    "d:\\code\\supa\\.git",
    "d:\\code\\security-guard",
    "d:\\code\\isp-ai-swarm-defense\\.git",
];

pub fn protected_process(name: &str) -> bool {
    let lowered = name.trim().to_lowercase();
    PROTECTED_PROCESSES.iter().any(|item| *item == lowered)
}

pub fn protected_task(name: &str) -> bool {
    let lowered = name.trim().to_lowercase();
    PROTECTED_TASK_PREFIXES
        .iter()
        .any(|prefix| lowered.starts_with(&prefix.to_lowercase()))
}

pub fn protected_path(path: &str) -> bool {
    let lowered = path.trim().to_lowercase();
    PROTECTED_PATHS
        .iter()
        .any(|prefix| lowered.starts_with(&prefix.to_lowercase()))
}

pub fn journal_path() -> String {
    env::var("SOAR_JOURNAL").unwrap_or_else(|_| "soar_rust_actions.jsonl".to_string())
}

pub fn append_journal(entry: &str) {
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(journal_path())
    {
        let _ = writeln!(file, "{}", entry);
    }
}

/// Verifie qu'une cible est une adresse IP plausible (anti injection PowerShell).
pub fn is_safe_address(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .chars()
            .all(|character| character.is_ascii_digit() || character == '.' || character == ':')
}
