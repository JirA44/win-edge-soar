"""Capteurs reflexes : detection autonome des urgences L4 (exfiltration,
ransomware, alteration des fichiers temoins).

Le moniteur tourne dans une boucle rapide (50 ms par defaut). Il ne coupe
jamais le reseau lui-meme : il produit une `Trigger` que le pont SOAR
transforme en ordre pour l'actuateur Rust. Le mode `dry_run` reste la
reference : la coupure reelle exige `--enforce`.

Garde-fous contre les faux positifs :
- l'exfiltration doit tenir au moins `confirm_samples` echantillons
  consecutifs (un seul pic de compteur ne suffit pas) ;
- les outils de sauvegarde et d'administration connus sont en liste blanche ;
- le seuil est configurable (150 Mo/s dans la proposition d'origine, 250 Mo/s
  par defaut ici car la machine de production fait du traitement video).
"""

from __future__ import annotations

import hashlib
import os
import time
from dataclasses import dataclass, field
from pathlib import Path

try:  # pragma: no cover - psutil present sur toutes les cibles Windows
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]


CANARY_CONTENT = b"DO_NOT_MODIFY_CANARY_TRIPWIRE_SWARM_DEFENSE_2026"
CANARY_NAMES = ("!000_finance_keys_2026.xlsx", "~zzz_recovery_seed.txt")

# Motifs d'outils legitimes qui manipulent les clichés ou encodent des scripts.
ALLOWED_COMMAND_PATTERNS = (
    "restore_network.ps1",
    "fix_pc_audit.ps1",
    "setup_defense.ps1",
    "vssadmin.exe create shadow",
    "veeam",
    "veeambackup",
    "acronis",
    "backup",
)

# Signatures d'actions destructrices (L4 direct).
CRITICAL_PATTERNS = (
    "vssadmin delete shadows",
    "vssadmin.exe delete shadows",
    "wbadmin delete catalog",
    "bcdedit /set {default} recoveryenabled no",
    "cipher /w",
)

# Signatures d'injection (L2, escalade automatique possible).
SUSPICIOUS_PATTERNS = ("-encodedcommand", "-enc ", "-e ")

DEFAULT_EXFIL_BYTES_PER_SEC = 250 * 1024 * 1024
DEFAULT_CONFIRM_SAMPLES = 3


@dataclass
class Trigger:
    level: int
    reason: str
    detail: str = ""
    evidence: dict = field(default_factory=dict)
    ts: float = field(default_factory=time.time)


class ReflexKillSwitchMonitor:
    """Surveillance reflexe de l'exfiltration, du ransomware et des canary."""

    def __init__(
        self,
        *,
        exfil_bytes_per_sec: float = DEFAULT_EXFIL_BYTES_PER_SEC,
        confirm_samples: int = DEFAULT_CONFIRM_SAMPLES,
        canary_dirs: list[Path] | None = None,
        net_counters=None,
    ) -> None:
        self.exfil_bytes_per_sec = exfil_bytes_per_sec
        self.confirm_samples = max(1, confirm_samples)
        self.canary_dirs = canary_dirs or self.default_canary_dirs()
        self._net_counters = net_counters or (lambda: psutil.net_io_counters() if psutil else None)
        self.last_net_io = self._net_counters()
        self.last_check = time.time()
        self.exfil_streak = 0
        self.triggered = False
        self.canary_baseline = self._canary_baseline()

    # ------------------------------------------------------------- canary
    @staticmethod
    def default_canary_dirs() -> list[Path]:
        profile = Path(os.environ.get("USERPROFILE", r"C:\Users\Public"))
        return [profile / "Documents", profile / "Desktop"]

    def _canary_paths(self) -> list[Path]:
        paths: list[Path] = []
        for directory in self.canary_dirs:
            for name in CANARY_NAMES:
                paths.append(directory / name)
        return paths

    def _canary_baseline(self) -> dict[Path, bytes]:
        baseline: dict[Path, bytes] = {}
        for path in self._canary_paths():
            try:
                baseline[path] = path.read_bytes()
            except OSError:
                continue
        return baseline

    def check_canaries(self) -> Trigger | None:
        for path, reference in self.canary_baseline.items():
            try:
                current = path.read_bytes()
            except OSError:
                return Trigger(
                    level=4,
                    reason="CANARY_MISSING",
                    detail=f"fichier temoin absent : {path}",
                    evidence={"path": str(path)},
                )
            if current != reference:
                return Trigger(
                    level=4,
                    reason="CANARY_MODIFIED",
                    detail=f"fichier temoin altere : {path}",
                    evidence={"path": str(path), "sha256": hashlib.sha256(current).hexdigest()},
                )
        return None

    # ---------------------------------------------------------- exfiltration
    def check_exfiltration(self) -> Trigger | None:
        current = self._net_counters()
        if current is None or self.last_net_io is None:
            return None
        now = time.time()
        delta = max(now - self.last_check, 0.001)
        sent = float(current.bytes_sent - self.last_net_io.bytes_sent)
        rate = sent / delta
        self.last_net_io = current
        self.last_check = now
        if rate >= self.exfil_bytes_per_sec:
            self.exfil_streak += 1
        else:
            self.exfil_streak = 0
        if self.exfil_streak >= self.confirm_samples:
            self.exfil_streak = 0
            return Trigger(
                level=4,
                reason="MASS_EXFILTRATION",
                detail=f"{rate / (1024 * 1024):.1f} Mo/s sortants sur {self.confirm_samples} echantillons",
                evidence={"bytes_per_sec": rate, "samples": self.confirm_samples},
            )
        return None

    # ------------------------------------------------------------ processus
    @staticmethod
    def _is_allowed(cmdline: str) -> bool:
        lowered = cmdline.lower()
        return any(pattern in lowered for pattern in ALLOWED_COMMAND_PATTERNS)

    def check_processes(self) -> list[Trigger]:
        triggers: list[Trigger] = []
        if psutil is None:
            return triggers
        for process in psutil.process_iter(["pid", "name", "cmdline", "exe"]):
            try:
                cmdline = " ".join(process.info.get("cmdline") or [])
                lowered = cmdline.lower()
                if not lowered or self._is_allowed(lowered):
                    continue
                for pattern in CRITICAL_PATTERNS:
                    if pattern in lowered:
                        triggers.append(
                            Trigger(
                                level=4,
                                reason="RANSOMWARE_SIGNATURE",
                                detail=f"{process.info.get('name')} : {pattern}",
                                evidence={
                                    "pid": process.info.get("pid"),
                                    "pattern": pattern,
                                    "exe": process.info.get("exe"),
                                },
                            )
                        )
                        break
                else:
                    for pattern in SUSPICIOUS_PATTERNS:
                        if pattern in lowered:
                            triggers.append(
                                Trigger(
                                    level=2,
                                    reason="ENCODED_COMMAND",
                                    detail=f"{process.info.get('name')} : {pattern}",
                                    evidence={
                                        "pid": process.info.get("pid"),
                                        "pattern": pattern,
                                        "exe": process.info.get("exe"),
                                    },
                                )
                            )
                            break
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                continue
        return triggers

    # ---------------------------------------------------------------- cycle
    def check_reflex_triggers(self) -> list[Trigger]:
        """Retourne la liste des reflexes declenches pendant ce cycle."""

        if self.triggered:
            return []
        triggers: list[Trigger] = []
        canary = self.check_canaries()
        if canary is not None:
            triggers.append(canary)
            self.triggered = True
            return triggers
        exfil = self.check_exfiltration()
        if exfil is not None:
            triggers.append(exfil)
            self.triggered = True
            return triggers
        triggers.extend(self.check_processes())
        return triggers
