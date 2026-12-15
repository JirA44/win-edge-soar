//! Alerte locale immediate (son + journal + message non bloquant).
//!
//! Le confinement ne doit jamais attendre l'affichage d'une boite de dialogue :
//! l'alerte est lancee dans un thread separe, jamais bloquante. La boite de
//! dialogue PowerShell classique est remplacee par `msg.exe` (visible dans la
//! session interactive) et par une entree de journal Windows.

use std::process::Command;

pub fn trigger_local_alert(level: u8, reason: &str) {
    let title = format!("ALERTE CYBERDEFENSE - PALIER L{}", level);
    let message = format!(
        "Confinement automatique L{}. Cause : {}. Rétablir le réseau avec restore_network.ps1 après vérification.",
        level, reason
    );
    let escaped_message = message.replace('\'', " ");
    let escaped_title = title.replace('\'', " ");

    std::thread::spawn(move || {
        let script = format!(
            "$ErrorActionPreference='SilentlyContinue'; \
             [console]::beep(1200,180); [console]::beep(1500,180); [console]::beep(1800,400); \
             New-EventLog -LogName Application -Source 'SwarmDefense' -ErrorAction SilentlyContinue | Out-Null; \
             Write-EventLog -LogName Application -Source 'SwarmDefense' -EventId 4001 -EntryType Warning -Message '{}' -ErrorAction SilentlyContinue; \
             msg.exe * \"{}\" /time:30",
            escaped_message, escaped_title
        );
        let _ = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &script])
            .spawn();
    });
}
