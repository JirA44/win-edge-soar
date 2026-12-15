"""Sonde EDR legere : collecte de signaux endpoint et persistence.

Volumetrie visee : un cycle complet doit rester sous 3 secondes pour ne pas
perturber le poste. Chaque collecte renvoie des `Signal` de `python_soar.tiers`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
from pathlib import Path

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None

from . import config
from .tiers import Signal

LOLBIN_PATTERNS = {
    "encoded_powershell": re.compile(r"powershell(\.exe)?\s+.*-(e|ec|enc|encodedcommand)\b", re.I),
    "downloadstring": re.compile(r"(downloadstring|invoke-webrequest|iwr|wget|curl)\b", re.I),
    "frombase64": re.compile(r"frombase64string|\bbase64\s+-d\b", re.I),
    "certutil_download": re.compile(r"certutil(\.exe)?\s+.*-(urlcache|url)\b", re.I),
    "rundll32_remote": re.compile(r"rundll32(\.exe)?\s+.*(https?://|javascript:)", re.I),
    "mshta_remote": re.compile(r"mshta(\.exe)?\s+.*https?://", re.I),
    "regsvr32_scrobj": re.compile(r"regsvr32(\.exe)?\s+.*scrobj", re.I),
    "hidden_start": re.compile(r"start-process.*-windowstyle\s+hidden", re.I),
    "vssadmin_delete": re.compile(r"vssadmin(\.exe)?\s+delete\s+shadows", re.I),
    "bcdedit_recovery": re.compile(r"bcdedit(\.exe)?\s+.*recoveryenabled\s+no", re.I),
}

SUSPICIOUS_NAMES = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "certutil.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "bitsadmin.exe",
}

SERVICES_PARENTS = {"services.exe", "w3wp.exe", "nginx.exe", "httpd.exe"}

WINDOWS_PARENT_MARKERS = ("explorer.exe", "wmiprvse.exe", "taskeng.exe", "svchost.exe")


def _run_ps(command: str, timeout: int = 25) -> str:
    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return completed.stdout or ""


def _process_cmdline(pid: int) -> str:
    try:
        return psutil.Process(pid).cmdline()  # type: ignore[union-attr]
    except Exception:
        return ""


def scan_processes() -> list[Signal]:
    """Detecte les chaines LOLBin, les processus caches et les ecritures massives."""

    signals: list[Signal] = []
    if psutil is None:
        return signals

    for proc in psutil.process_iter(["pid", "name", "ppid", "username", "create_time"]):
        try:
            info = proc.info
            name = (info.get("name") or "").lower()
            if not name:
                continue
            cmdline = " ".join(_process_cmdline(info["pid"]))
            upper = cmdline[:4000]
            for label, pattern in LOLBIN_PATTERNS.items():
                if pattern.search(upper):
                    severity = "high" if label in {
                        "encoded_powershell",
                        "certutil_download",
                        "rundll32_remote",
                        "mshta_remote",
                        "vssadmin_delete",
                    } else "medium"
                    signals.append(
                        Signal(
                            family="endpoint",
                            confidence=severity,
                            detail=f"chaine suspecte {label} dans {name}",
                            evidence={
                                "pid": info["pid"],
                                "process": name,
                                "pattern": label,
                                "cmdline": upper[:500],
                                "username": info.get("username"),
                            },
                            source="edr.process",
                        )
                    )
                    break

            try:
                parent = psutil.Process(info["ppid"]) if info.get("ppid") else None
                parent_name = (parent.name() if parent else "").lower()
            except Exception:
                parent_name = ""
            if name in SUSPICIOUS_NAMES and parent_name in SERVICES_PARENTS:
                signals.append(
                    Signal(
                        family="endpoint",
                        confidence="medium",
                        detail=f"{name} lance depuis {parent_name}",
                        evidence={"pid": info["pid"], "process": name, "parent": parent_name},
                        source="edr.process",
                    )
                )

            try:
                io = proc.io_counters()
            except Exception:
                io = None
            if io and io.write_bytes > 512 * 1024 * 1024:
                signals.append(
                    Signal(
                        family="ransomware",
                        confidence="medium",
                        detail=f"ecriture massive {int(io.write_bytes / 1024 / 1024)} Mo par {name}",
                        evidence={
                            "pid": info["pid"],
                            "process": name,
                            "write_bytes": int(io.write_bytes),
                        },
                        source="edr.io",
                    )
                )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return signals


def _scheduled_tasks() -> dict[str, str]:
    raw = _run_ps(
        "Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' } | "
        "ForEach-Object { $_.TaskName + '|' + ($_.Actions | ForEach-Object { $_.Execute }) }"
    )
    tasks: dict[str, str] = {}
    for line in raw.splitlines():
        if "|" not in line:
            continue
        name, _, execute = line.partition("|")
        tasks[name.strip()] = execute.strip()
    return tasks


def _run_keys() -> dict[str, str]:
    raw = _run_ps(
        "$paths = @('HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',"
        "'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',"
        "'HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run');"
        "$out = @(); foreach ($p in $paths) { if (Test-Path $p) { "
        "(Get-ItemProperty $p).PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | "
        "ForEach-Object { $out += ($p + '::' + $_.Name + '=' + $_.Value) } } }; $out"
    )
    keys: dict[str, str] = {}
    for line in raw.splitlines():
        line = line.strip()
        if line and "::" in line:
            name, _, value = line.partition("=")
            keys[name.strip()] = value.strip()
    return keys


def scan_persistence(baseline_path: Path | None = None) -> tuple[list[Signal], dict]:
    """Compare la persistence a la baseline et journalise la nouvelle baseline."""

    baseline_path = baseline_path or (config.BASELINE_DIR / "persistence.json")
    current = {"tasks": _scheduled_tasks(), "run_keys": _run_keys()}
    signals: list[Signal] = []
    try:
        previous = json.loads(baseline_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        previous = {}

    for section, entries in current.items():
        old = previous.get(section, {})
        for name, value in entries.items():
            if name not in old:
                if section == "run_keys" or any(
                    token in value.lower() for token in ("powershell", "cmd.exe", "wscript", "mshta", "http")
                ):
                    signals.append(
                        Signal(
                            family="persistence",
                            confidence="medium",
                            detail=f"nouvelle persistance {section} : {name}",
                            evidence={"section": section, "name": name, "value": value[:300]},
                            source="edr.persistence",
                        )
                    )
        for name in old:
            if name not in entries:
                signals.append(
                    Signal(
                        family="persistence",
                        confidence="low",
                        detail=f"persistance disparue {section} : {name}",
                        evidence={"section": section, "name": name},
                        source="edr.persistence",
                    )
                )

    try:
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        baseline_path.write_text(json.dumps(current, indent=2, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass
    return signals, current


def scan_listeners() -> tuple[list[Signal], list[dict]]:
    """Liste les sockets en ecoute sur toutes les interfaces (surface reseau)."""

    exposed: list[dict] = []
    signals: list[Signal] = []
    if psutil is None:
        return signals, exposed
    for conn in psutil.net_connections(kind="inet"):
        if conn.status != "LISTEN" or not conn.laddr:
            continue
        if conn.laddr.ip not in ("0.0.0.0", "::"):
            continue
        try:
            name = psutil.Process(conn.pid).name() if conn.pid else "System"
        except Exception:
            name = "Inconnu"
        exposed.append({"port": conn.laddr.port, "ip": conn.laddr.ip, "process": name})
    if exposed:
        signals.append(
            Signal(
                family="exposure",
                confidence="medium",
                detail=f"{len(exposed)} port(s) en ecoute sur toutes les interfaces",
                evidence={"listeners": exposed[:50]},
                source="edr.network",
            )
        )
    return signals, exposed


def scan_file_integrity(path: Path | None = None) -> list[Signal]:
    """Compare les empreintes des fichiers critiques (si la reference existe)."""

    reference = path or config.SECURITY_GUARD_CRITICAL_HASHES
    try:
        data = json.loads(reference.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    entries = data.get("files", data) if isinstance(data, dict) else {}
    if not isinstance(entries, dict):
        return []
    signals: list[Signal] = []
    for file_path, expected in list(entries.items())[:50]:
        if not isinstance(expected, str) or len(expected) < 32:
            continue
        target = Path(file_path)
        if not target.exists():
            continue
        digest = hashlib.sha256()
        try:
            with target.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
        except OSError:
            continue
        if digest.hexdigest() != expected.lower():
            signals.append(
                Signal(
                    family="integrity",
                    confidence="high",
                    detail=f"empreinte divergente : {target}",
                    evidence={"path": str(target), "expected": expected[:16], "actual": digest.hexdigest()[:16]},
                    source="edr.integrity",
                )
            )
    return signals


def collect_signals(*, include_persistence: bool = True) -> list[Signal]:
    """Cycle de collecte complet."""

    signals = scan_processes()
    signals.extend(scan_listeners()[0])
    signals.extend(scan_file_integrity())
    if include_persistence:
        signals.extend(scan_persistence()[0])
    return signals


def security_guard_signals(events_path: Path | None = None, *, tail: int = 40) -> list[Signal]:
    """Traduit les derniers cycles du security-guard en signaux host."""

    path = events_path or config.SECURITY_GUARD_EVENTS
    mapping = {
        "defender_confirmed": ("malware", "high"),
        "integrity_tamper": ("integrity", "high"),
        "exfiltration": ("exfiltration", "high"),
        "credential_replay": ("credential", "high"),
        "secret_exposure": ("credential", "high"),
        "suspicious_process": ("endpoint", "medium"),
        "behavior_anomaly": ("endpoint", "medium"),
        "new_startup": ("persistence", "medium"),
        "auth_anomaly": ("credential", "medium"),
        "log_tamper": ("integrity", "high"),
        "monitor_tamper": ("integrity", "high"),
        "resource_exhaustion": ("network_behaviour", "medium"),
    }
    signals: list[Signal] = []
    try:
        with path.open("r", encoding="utf-8") as handle:
            lines = handle.readlines()[-tail:]
    except OSError:
        return signals
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        result = payload.get("result") if isinstance(payload, dict) else None
        if not isinstance(result, dict):
            continue
        for raw in result.get("signals", []) or []:
            category = raw.get("category", "")
            family, default_confidence = mapping.get(category, ("endpoint", "low"))
            confidence = raw.get("confidence", default_confidence)
            if family not in {f for f, _ in mapping.values()}:
                family = "endpoint"
            signals.append(
                Signal(
                    family=family,
                    confidence=confidence if confidence in {"low", "medium", "high"} else "low",
                    detail=raw.get("detail", category),
                    evidence=raw.get("evidence", {}),
                    source="security-guard",
                    ts=time.time(),
                )
            )
    return signals
