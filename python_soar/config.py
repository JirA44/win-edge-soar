"""Configuration du runtime SOAR Windows 11 (autonomous defense).

Les valeurs par defaut sont sobres : aucune action destructrice n'est executee
sans `--enforce`, et les chemins d'etat vivent sur D: (jamais sur C:).
"""

from __future__ import annotations

import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNTIME_DIR = REPO_ROOT / "python_soar"

STATE_DIR = Path(os.environ.get("SOAR_STATE_DIR", r"D:\Temp\mammouth\autodefs"))
JOURNAL_DIR = STATE_DIR / "journal"
QUARANTINE_DIR = STATE_DIR / "quarantine"
HONEYPOT_DIR = STATE_DIR / "honeypot"
BASELINE_DIR = STATE_DIR / "baseline"

RUST_ACTUATOR_HOST = os.environ.get("SOAR_ACTUATOR_HOST", "127.0.0.1")
RUST_ACTUATOR_PORT = int(os.environ.get("SOAR_ACTUATOR_PORT", "9944"))
HONEYPOT_HOST = os.environ.get("SOAR_HONEYPOT_HOST", "127.0.0.1")
HONEYPOT_PORT = int(os.environ.get("SOAR_HONEYPOT_PORT", "8899"))

FIREWALL_PREFIX = "SOAR-AutoDef"
RULE_BLOCK_IP = f"{FIREWALL_PREFIX}-blockip"
RULE_EGRESS_CUT = f"{FIREWALL_PREFIX}-egress-cut"

QUIET_SECONDS = int(os.environ.get("SOAR_QUIET_SECONDS", "180"))
BLOCK_TTL_SECONDS = int(os.environ.get("SOAR_BLOCK_TTL_SECONDS", "900"))
EGRESS_CUT_TTL_SECONDS = int(os.environ.get("SOAR_EGRESS_CUT_TTL_SECONDS", "600"))
WALAN_CUT_TTL_SECONDS = int(os.environ.get("SOAR_WAN_CUT_TTL_SECONDS", "300"))
MAX_AUTO_ACTIONS = int(os.environ.get("SOAR_MAX_AUTO_ACTIONS", "3"))
ACTION_WINDOW_SECONDS = int(os.environ.get("SOAR_ACTION_WINDOW_SECONDS", "900"))
CYCLE_SECONDS = int(os.environ.get("SOAR_CYCLE_SECONDS", "60"))

SECURITY_GUARD_EVENTS = Path(
    os.environ.get("SOAR_GUARD_EVENTS", r"D:\Code\security-guard\logs\events.jsonl")
)
SECURITY_GUARD_ALERTS = Path(
    os.environ.get("SOAR_GUARD_ALERTS", r"D:\Code\security-guard\logs\alerts.log")
)
SECURITY_GUARD_CRITICAL_HASHES = Path(
    os.environ.get("SOAR_CRITICAL_HASHES", r"D:\Code\security-guard\config\critical_hashes.json")
)

PROTECTED_PROCESSES = frozenset(
    {
        "system",
        "system idle process",
        "registry",
        "memory compression",
        "explorer.exe",
        "services.exe",
        "lsass.exe",
        "wininit.exe",
        "csrss.exe",
        "winlogon.exe",
        "smss.exe",
        "svchost.exe",
        "defender.exe",
        "msmpeng.exe",
        "securityhealthservice.exe",
        "securityhealthsystray.exe",
        "pythonw.exe",
        "python.exe",
        "ollama.exe",
        "git.exe",
        "node.exe",
        "postgres.exe",
        "gitea.exe",
    }
)

PROTECTED_TASK_PREFIXES = (
    "Microsoft",
    "OneDrive",
    "GoogleUpdate",
    "Adobe",
    "SecurityGuard",
    "MasterCLI",
    "SUPA",
    "WindowsDefender",
    "Ollama",
)

PROTECTED_PATHS = (
    r"c:\windows",
    r"c:\program files",
    r"c:\program files (x86)",
    r"d:\code\supa\.git",
    r"d:\code\security-guard",
    r"d:\temp\mammouth\autodefs",
)

EGRESS_ALLOW_PROGRAMS = (
    r"d:\ai-tools\python\python.exe",
    r"d:\ai-tools\python\pythonw.exe",
    r"d:\tools\ffmpeg.exe",
    r"d:\code\supa",
)

ALERT_LOG = "D:\\Temp\\mammouth\\autodefs\\alerts.log"
DECISION_LOG = "D:\\Temp\\mammouth\\autodefs\\journal\\decisions.jsonl"
ACTION_LOG = "D:\\Temp\\mammouth\\autodefs\\journal\\actions.jsonl"
STATE_FILE = "D:\\Temp\\mammouth\\autodefs\\state.json"


def ensure_dirs() -> None:
    """Cree les repertoires d'etat (D: par defaut)."""

    for path in (STATE_DIR, JOURNAL_DIR, QUARANTINE_DIR, HONEYPOT_DIR, BASELINE_DIR):
        path.mkdir(parents=True, exist_ok=True)
