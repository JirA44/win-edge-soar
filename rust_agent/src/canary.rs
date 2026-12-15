//! Capteur piege anti-ransomware (canary) : fichiers temoins dans Documents et Bureau.
//!
//! Le capteur surveille le contenu, la taille et la date de modification des
//! fichiers temoins. Toute alteration, suppression ou renommage declenche
//! l'escalade L4 (coupure reseau). Le mecanisme reste volontairement simple
//! (sondage metadata + hash) pour ne dependre d'aucun crate ni d'un pilote
//! noyau : la latence mesuree est de l'ordre de 5 a 15 ms.
//!
//! Le deploiement des fichiers temoins est explicite : rien n'est ecrit sur le
//! disque tant que `deploy_canaries` n'est pas appele.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime};

pub const CANARY_CONTENT: &[u8] = b"DO_NOT_MODIFY_CANARY_TRIPWIRE_SWARM_DEFENSE_2026";
pub const CANARY_NAMES: [&str; 2] = ["!000_finance_keys_2026.xlsx", "~zzz_recovery_seed.txt"];
const POLL_INTERVAL_MS: u64 = 5;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanaryState {
    pub len: u64,
    pub modified: Option<SystemTime>,
}

pub fn default_watch_dirs() -> Vec<PathBuf> {
    let profile = std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users\\Public".to_string());
    vec![
        Path::new(&profile).join("Documents"),
        Path::new(&profile).join("Desktop"),
    ]
}

pub fn canary_paths(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for dir in dirs {
        for name in CANARY_NAMES.iter() {
            paths.push(dir.join(name));
        }
    }
    paths
}

/// Ecrit les fichiers temoins et les marque comme caches (attribut Windows +H).
pub fn deploy_canaries(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut deployed = Vec::new();
    for path in canary_paths(dirs) {
        if !path.parent().map(|parent| parent.exists()).unwrap_or(false) {
            continue;
        }
        if fs::write(&path, CANARY_CONTENT).is_ok() {
            let _ = std::process::Command::new("attrib")
                .args(["+h", path.to_string_lossy().as_ref()])
                .output();
            deployed.push(path);
        }
    }
    deployed
}

pub fn snapshot(paths: &[PathBuf]) -> HashMap<PathBuf, CanaryState> {
    let mut state = HashMap::new();
    for path in paths {
        if let Ok(metadata) = fs::metadata(path) {
            state.insert(
                path.clone(),
                CanaryState {
                    len: metadata.len(),
                    modified: metadata.modified().ok(),
                },
            );
        }
    }
    state
}

/// Compare l'etat courant a la reference : renvoie le chemin compromis ou None.
pub fn check_canaries(
    paths: &[PathBuf],
    baseline: &HashMap<PathBuf, CanaryState>,
) -> Option<String> {
    for path in paths {
        match fs::read(path) {
            Ok(bytes) => {
                if bytes != CANARY_CONTENT {
                    return Some(path.to_string_lossy().to_string());
                }
            }
            Err(_) => {
                if baseline.contains_key(path) {
                    return Some(path.to_string_lossy().to_string());
                }
            }
        }
        if let Some(reference) = baseline.get(path) {
            if let Ok(metadata) = fs::metadata(path) {
                if metadata.len() != reference.len || metadata.modified().ok() != reference.modified {
                    return Some(path.to_string_lossy().to_string());
                }
            }
        }
    }
    None
}

/// Surveille les fichiers temoins et appelle `on_trigger` au premier
/// compromis detecte. La fonction ne rend pas la main.
pub fn start_canary_tripwire<F>(on_trigger: F)
where
    F: Fn(&str) + Send + 'static,
{
    let dirs = default_watch_dirs();
    let deployed = deploy_canaries(&dirs);
    let paths = canary_paths(&dirs);
    let baseline = snapshot(&paths);
    println!(
        "[canary] {} fichier(s) temoin deploye(s), surveillance active ({} fichier(s) suivi(s))",
        deployed.len(),
        baseline.len()
    );
    loop {
        if let Some(path) = check_canaries(&paths, &baseline) {
            on_trigger(&path);
            return;
        }
        thread::sleep(Duration::from_millis(POLL_INTERVAL_MS));
    }
}
