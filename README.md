# win-edge-soar

[![Win-Edge SOAR CI](https://github.com/JirA44/win-edge-soar/actions/workflows/ci.yml/badge.svg)](https://github.com/JirA44/win-edge-soar/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Bras arme Windows 11 du moteur `isp-ai-swarm-defense` : capture TLS (JA4), reaction graduee T0..T4, EDR local, honeypot T3 et export de features anonymisees.**

`win-edge-soar` ne contient pas le moteur de detection : il l'exploite. Le
moteur (detection mathematique, calibration, familles A/B/C1/C2/D) reste dans
[`isp-ai-swarm-defense`](https://github.com/JirA44/isp-ai-swarm-defense), qui
reste portable (Python + numpy). Ce depot est specifique a Windows 11 et
necessite des droits administrateur pour les actions de confinement.

## Architecture

```text
Trafic entrant (443/80)
        |
        v
+-------------------------------------------+
| rust_agent (Rust, sans dependance)       |
|  - proxy TLS pass-through : parse le      |
|    ClientHello, calcule JA4 (SNI, GREASE  |
|    filtre) sans casser le chiffrement      |
|  - actuateur JSON-lines sur 127.0.0.1:9944|
|    (firewall, kill, quarantine, egress,   |
|     coupure WAN, snapshot)                |
|  - export anonymise (sel ephemere RAM)    |
+----------------------+--------------------+
                       | JSON / TCP local
                       v
+-------------------------------------------+
| python_soar (Python)                     |
|  - moteur de decision T0..T4 (2 familles  |
|    independantes dont 1 preuve)           |
|  - sonde EDR locale (LOLBin, persistance, |
|    integrite, listeners)                  |
|  - adaptateur swarm_defense (T0..T3)     |
|  - filtre NAT (entropie JA4)              |
|  - honeypot T3 (tarpit + signatures)      |
|  - ledger de rehabilitation (P4)          |
+----------------------+--------------------+
                       | journal JSONL (D:)
                       v
              D:\Temp\mammouth\autodefs\
```

## Echelle de reaction (cote hote)

| Tier | Condition | Actions |
|---|---|---|
| T0 | aucune famille au-dessus du seuil | journalisation seule |
| T1 | une famille souple | observation densifiee, preuve conservee |
| T2 | une famille de preuve | arret du processus, mise en quarantaine, desactivation de la persistance |
| T3 | une famille de preuve + une famille independante | blocage IP, coupure egress, snapshot VSS |
| T4 | ransomware / exfiltration massive | coupure WAN (validation humaine par defaut) |

Regles de securite appliquees par le code :

- jamais de coupure WAN sans deux familles independantes dont une famille de
  preuve ;
- budget d'actions auto par fenetre de 15 minutes (anti auto-denial of service) ;
- declassement uniquement apres 180 s sans nouvelle preuve (phase P4) ;
- liste d'allowlist : processus, taches et chemins proteges ne sont jamais
  arretes ;
- `dry_run` par defout : rien n'est execute sans `--enforce`.

## Confinement progressif L1 -> L4 (execution autonome)

L'escalade est pilotee par le pont Python (`escalation.py`, `reflex.py`) et
executee par l'actuateur Rust (`containment.rs`). Le protocole local est un
objet JSON par ligne : `{"level": 3, "reason": "...", "target_ip": "..."}`.

| Niveau | Declencheur | Actions | Impact |
|---|---|---|---|
| L1 | essaim T3 / IP hostile | regle firewall entrante + deviation honeypot | aucun impact sur l'usage normal |
| L2 | shell enfant d'un service expose, script encode | arret du processus + blocage reseau du binaire | le service concerne seul est arrete |
| L3 | 3 alertes L2 en 10 s, 25 IP en 10 s, mouvement lateral | carte `SwarmDMZ` desactivee + egress bloque | la DMZ est figee, le LAN reste actif |
| L4 | canary altere, `vssadmin delete shadows`, exfiltration > 250 Mo/s sur 3 echantillons | firewall in/out bloques + toutes les cartes desactivees + alerte locale | poste isole, retour uniquement via `restore_network.ps1` |

Regles de securite appliquees par le code :

- `dry_run` par defaut : aucune commande destructive n'est executee sans
  `--enforce`, et le kill-switch reflexe exige en plus `--auto-killswitch` ;
- les adresses IP sont validees avant interpolation PowerShell ;
- processus, taches et chemins proteges ne sont jamais arretes ;
- la coupure L4 n'est jamais retablie automatiquement ;
- `restore_network.ps1` est le seul chemin de retour (il doit rester hors de
  portee du ransomware : le copier sur une cle USB ou un support de
  sauvegarde).

Capteur canary anti-ransomware (`rust_agent/src/canary.rs`) : deux fichiers
temoins caches dans `Documents` et `Bureau`, surveilles par sondage
metadata + contenu (latence 5 a 15 ms, aucune dependance, aucun pilote).
Le deploiement est explicite :

```powershell
python -m python_soar.cli canary            # deploie les temoins
python -m python_soar.cli canary --remove   # les retire
.\rust_agent\target\release\win_swarm_actuator.exe canary   # surveillance continue
```

Capteurs reflexes Python (`reflex.py`, boucle 50 ms) : exfiltration massive
(3 echantillons consecutifs au-dessus du seuil), signatures ransomware,
scripts encodes, alteration des canary. Les outils de sauvegarde connus et les
scripts d'administration sont en liste blanche.

Garde de surface (`port_guard.py`) : les ports publiquement exposes non
autorises sont **signales** par defaut (`report`) ; le mode `block` cree une
regle firewall, il doit etre active explicitement car il coupe l'acces aux
services non declares (Ollama, Gitea, PostgreSQL, tableaux de bord).

Exercice d'escalade sans risque :

```powershell
python -m python_soar.cli drill              # L1 -> L2 -> L3 -> L4 en dry-run
python -m python_soar.cli ports              # ports exposes non autorises
python -m python_soar.cli reflex             # evaluation immediate des reflexes
```

## Installation (Windows 11)

Prerequis : Windows 11, Python 3.10+, Rust (toolchain MSVC), droits
administrateur pour les actions de confinement.

```powershell
git clone https://github.com/JirA44/win-edge-soar.git
cd win-edge-soar

# compile de l'agent Rust (aucune dependance externe, compile hors-ligne)
cd rust_agent
cargo build --release --offline
cd ..

# dependances Python minimales
python -m pip install -r requirements.txt

# etat et audit
python -m python_soar.cli status
python -m python_soar.cli scan
```

## Utilisation

```powershell
# un cycle SOAR complet en simulation (dry-run)
python -m python_soar.cli once

# decision seule, sans collecte
python -m python_soar.cli simulate --scenario calme scanner_unique deux_familles_avec_preuve ransomware

# daemon (observation par defaut)
python -m python_soar.cli run --interval 60

# daemon autonome complet (reflexes L2/L4 + garde de ports + escalade)
python -m python_soar.cli run --enforce --auto-killswitch --port-guard report

# execution reelle (admin requis, a considerer comme dangereux)
python -m python_soar.cli run --enforce

# honeypot T3 local
python -m python_soar.cli honeypot --port 8899

# export de features anonymisees (RGPD) depuis un log d'acces
python -m python_soar.cli anon D:\logs\access.log --out-dir D:\Temp\anonymized

# audit du poste + scores par projet (depot win11-sec-audit)
python -m python_soar.cli audit --projects
```

Actuateur Rust isole :

```powershell
$env:SOAR_DRY_RUN = "1"
.\rust_agent\target\release\win_swarm_actuator.exe actuator
# autre terminal
'{"action":"block_ip","target":"203.0.113.10","reason":"test"}' | .\rust_agent\target\release\win_swarm_actuator.exe help
```

Proxy JA4 (sans pilote WinDivert, TLS non casse) :

```powershell
$env:SOAR_PROXY_LISTEN = "127.0.0.1:8443"
.\rust_agent\target\release\win_swarm_actuator.exe proxy
# une ligne JSON par connexion : {"ts":...,"client":...,"sni":...,"ja4":"t13d..."}
```

## Tests

```powershell
python -m pytest tests -q          # 38 tests (decision, actuateur, bridge, honeypot, NAT, escalade, reflexes)
cd rust_agent; cargo build --release --offline
.\target\release\win_swarm_actuator.exe selftest   # SHA-256, confinement L1, canary, validation d'adresse
powershell -ExecutionPolicy Bypass -File .\scripts\verify_and_build.ps1
```

## Limites honnetes

- Les seuils de `swarm_defense` sont calibres sur trafic simule : un
  calibrage "shadow" sur trafic reel est obligatoire avant `--enforce`.
- Le proxy JA4 observe le ClientHello en pass-through : il ne voit pas le
  contenu chiffre, et ne fonctionne que si le trafic passe par lui (reverse
  proxy ou redirection explicite).
- Le filtre NAT est une heuristique : une forte diversite JA4 est un indice,
  pas une preuve.
- La coupure L4 coupe aussi l'acces a Internet du poste : c'est le dernier
  ressort, il est irreversible automatiquement et doit etre teste en
  laboratoire. Elle est desactivee par defaut (`--auto-killswitch` requis).
- Le seuil d'exfiltration (250 Mo/s sur 3 echantillons de 50 ms) est un
  compromis : les sauvegardes et le traitement video peuvent le depasser, d'ou
  la liste blanche et la confirmation par echantillons.
- Le canary est surveille par sondage (5 a 15 ms), pas par
  `ReadDirectoryChangesW` : aucun code natif n'est requis, mais la latence
  est superieure a une notification noyau.
- `WinDivert` n'est pas embarque : la capture noyau n'est pas implementee
  ici, le proxy JA4 est l'alternative sans pilote.
- L'alerte locale (`msg.exe` + bips + journal Windows) n'est visible que
  depuis la session interactive de l'utilisateur, pas depuis la session 0 d'un
  service SYSTEM.
- Les regles de pare-feu creees en L3/L4 (`DefaultOutboundAction Block`)
  sont retablies uniquement par `restore_network.ps1`.

## Licence

MIT — voir `LICENSE`.
