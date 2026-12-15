"""Actuateur Windows 11 : executes les reactions, journalise l'annulation.

Principes :
- `dry_run` par defaut : aucune commande destructive n'est lancee sans
  `--enforce` ;
- toute action produit une commande d'annulation (`undo`) et est ecrite dans
  le journal `actions.jsonl` ;
- les cibles protegees (processus, taches, chemins) sont refusees ;
- les actions reseau (blocage IP, coupure egress, coupure WAN) sont horodatees
  dans un ledger pour liberation automatique apres expiration.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import shutil
import subprocess
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import config


@dataclass
class ActionResult:
    verb: str
    target: str
    ok: bool
    dry_run: bool
    command: str = ""
    undo_command: str = ""
    detail: str = ""
    requires_admin: bool = False
    action_id: str = ""
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return asdict(self)


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class Actuator:
    """Executeur d'actions de confinement, reversible et journalise."""

    def __init__(self, *, dry_run: bool = True, journal_path: Path | None = None) -> None:
        self.dry_run = dry_run
        self.journal_path = Path(journal_path) if journal_path else Path(config.ACTION_LOG)
        self.results: list[ActionResult] = []

    # ---------------------------------------------------------------- utils
    def _log(self, result: ActionResult) -> ActionResult:
        self.results.append(result)
        self.journal_path.parent.mkdir(parents=True, exist_ok=True)
        with self.journal_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(result.to_dict(), ensure_ascii=False) + "\n")
        return result

    def _run(self, script: str, *, requires_admin: bool) -> tuple[bool, str]:
        if self.dry_run:
            return True, "dry-run: commande simulee"
        if requires_admin and not is_admin():
            return False, "privileges administrateur requis"
        try:
            completed = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True,
                text=True,
                timeout=90,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"echec execution: {exc}"
        if completed.returncode != 0:
            return False, (completed.stderr or completed.stdout or "code non nul").strip()[:400]
        return True, (completed.stdout or "").strip()[:400]

    # ------------------------------------------------------------ allowlist
    @staticmethod
    def is_protected_process(name: str) -> bool:
        return (name or "").strip().lower() in config.PROTECTED_PROCESSES

    @staticmethod
    def is_protected_task(name: str) -> bool:
        lowered = (name or "").lower()
        return any(lowered.startswith(prefix.lower()) for prefix in config.PROTECTED_TASK_PREFIXES)

    @staticmethod
    def is_protected_path(path: str) -> bool:
        lowered = (path or "").lower()
        return any(lowered.startswith(prefix.lower()) for prefix in config.PROTECTED_PATHS)

    # ------------------------------------------------------------- actions
    def block_ip(self, ip: str, *, direction: str = "Inbound", ttl_seconds: int | None = None) -> ActionResult:
        if not ip:
            return self._log(ActionResult("block_ip", ip, False, self.dry_run, detail="IP vide"))
        ttl = ttl_seconds if ttl_seconds is not None else config.BLOCK_TTL_SECONDS
        rule = f"{config.RULE_BLOCK_IP}-{ip.replace('.', '_').replace(':', '_')}-{direction}"
        command = (
            f"New-NetFirewallRule -DisplayName '{rule}' -Direction {direction} "
            f"-RemoteAddress '{ip}' -Action Block -Profile Any | Out-Null"
        )
        undo = f"Remove-NetFirewallRule -DisplayName '{rule}' -ErrorAction SilentlyContinue"
        ok, detail = self._run(command, requires_admin=True)
        return self._log(
            ActionResult(
                "block_ip",
                ip,
                ok,
                self.dry_run,
                command,
                undo,
                f"{detail} (ttl={ttl}s, direction={direction})",
                requires_admin=True,
            )
        )

    def unblock_ip(self, ip: str) -> ActionResult:
        rule = f"{config.RULE_BLOCK_IP}-{ip.replace('.', '_').replace(':', '_')}"
        command = f"Get-NetFirewallRule -DisplayName '{rule}-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"
        ok, detail = self._run(command, requires_admin=True)
        return self._log(ActionResult("unblock_ip", ip, ok, self.dry_run, command, "", detail, requires_admin=True))

    def kill_process(self, pid: int, *, name: str = "") -> ActionResult:
        if name and self.is_protected_process(name):
            return self._log(
                ActionResult("kill_process", str(pid), False, self.dry_run, detail=f"processus protege: {name}")
            )
        command = f"Stop-Process -Id {int(pid)} -Force -ErrorAction Stop"
        ok, detail = self._run(command, requires_admin=True)
        return self._log(
            ActionResult("kill_process", str(pid), ok, self.dry_run, command, "", detail, requires_admin=True)
        )

    def quarantine_file(self, path: str) -> ActionResult:
        source = Path(path)
        if self.is_protected_path(str(source)):
            return self._log(
                ActionResult("quarantine_file", str(source), False, self.dry_run, detail="chemin protege")
            )
        if not source.exists():
            return self._log(
                ActionResult("quarantine_file", str(source), False, self.dry_run, detail="fichier absent")
            )
        digest = _sha256(source)
        config.QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
        target = config.QUARANTINE_DIR / f"{source.name}.{digest[:12]}.quarantine"
        command = f"Move-Item -LiteralPath '{source}' -Destination '{target}' -Force"
        undo = f"Move-Item -LiteralPath '{target}' -Destination '{source}' -Force"
        if self.dry_run:
            ok, detail = True, f"dry-run: deplacement vers {target} (sha256={digest[:16]})"
        else:
            try:
                shutil.move(str(source), str(target))
                ok, detail = True, f"quarantaine sha256={digest[:16]}"
            except OSError as exc:
                ok, detail = False, f"echec quarantaine: {exc}"
        return self._log(
            ActionResult(
                "quarantine_file",
                str(source),
                ok,
                self.dry_run,
                command,
                undo,
                detail,
                requires_admin=True,
            )
        )

    def disable_task(self, task_name: str) -> ActionResult:
        if self.is_protected_task(task_name):
            return self._log(
                ActionResult("disable_task", task_name, False, self.dry_run, detail="tache protegee")
            )
        command = f"Disable-ScheduledTask -TaskName '{task_name}' -ErrorAction Stop | Out-Null"
        undo = f"Enable-ScheduledTask -TaskName '{task_name}' -ErrorAction SilentlyContinue | Out-Null"
        ok, detail = self._run(command, requires_admin=True)
        return self._log(
            ActionResult("disable_task", task_name, ok, self.dry_run, command, undo, detail, requires_admin=True)
        )

    def stop_service(self, service_name: str) -> ActionResult:
        command = f"Stop-Service -Name '{service_name}' -Force -ErrorAction Stop"
        undo = f"Start-Service -Name '{service_name}' -ErrorAction SilentlyContinue"
        ok, detail = self._run(command, requires_admin=True)
        return self._log(
            ActionResult("stop_service", service_name, ok, self.dry_run, command, undo, detail, requires_admin=True)
        )

    def cut_egress(self, *, allow_programs: tuple[str, ...] = config.EGRESS_ALLOW_PROGRAMS) -> ActionResult:
        """Coupe la sortie Internet en passant le profil firewall en Block.

        Les programmes explicitement autorises restent autorises : sur Windows,
        une regle `allow` prevaut sur la politique par defaut du profil.
        """

        profiles = "Domain,Private,Public"
        command = (
            f"Set-NetFirewallProfile -Profile {profiles} -DefaultOutboundAction Block -ErrorAction Stop"
        )
        undo = f"Set-NetFirewallProfile -Profile {profiles} -DefaultOutboundAction Allow -ErrorAction SilentlyContinue"
        ok, detail = self._run(command, requires_admin=True)
        return self._log(
            ActionResult(
                "cut_egress",
                "outbound-default-block",
                ok,
                self.dry_run,
                command,
                undo,
                f"{detail} (allow: {', '.join(allow_programs) or 'aucun'})",
                requires_admin=True,
            )
        )

    def restore_egress(self) -> ActionResult:
        profiles = "Domain,Private,Public"
        command = f"Set-NetFirewallProfile -Profile {profiles} -DefaultOutboundAction Allow -ErrorAction SilentlyContinue"
        ok, detail = self._run(command, requires_admin=True)
        return self._log(ActionResult("restore_egress", "outbound-default-allow", ok, self.dry_run, command, "", detail))

    def cut_wan(self, *, exclude: tuple[str, ...] = ("Loopback",)) -> ActionResult:
        """Dernier recours : desactive les adaptateurs physiques (time-boxe)."""

        exclusions = "|".join(exclude)
        command = (
            "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' "
            f"-and $_.InterfaceDescription -notmatch '{exclusions}' }} "
            "| ForEach-Object { $_.Name }"
        )
        listing = self._run(command, requires_admin=True)
        adapters = [line.strip() for line in listing[1].splitlines() if line.strip()]
        disable = (
            "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' "
            f"-and $_.InterfaceDescription -notmatch '{exclusions}' }} "
            "| Disable-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue"
        )
        undo = (
            "Get-NetAdapter | Where-Object { $_.InterfaceDescription -notmatch 'Loopback' } "
            "| Enable-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue"
        )
        ok, detail = self._run(disable, requires_admin=True)
        return self._log(
            ActionResult(
                "cut_wan",
                ",".join(adapters) or "aucun",
                ok,
                self.dry_run,
                disable,
                undo,
                f"{detail} (adapters: {adapters})",
                requires_admin=True,
            )
        )

    def restore_wan(self) -> ActionResult:
        command = (
            "Get-NetAdapter | Where-Object { $_.InterfaceDescription -notmatch 'Loopback' } "
            "| Enable-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue"
        )
        ok, detail = self._run(command, requires_admin=True)
        return self._log(ActionResult("restore_wan", "all-adapters", ok, self.dry_run, command, "", detail))

    def snapshot(self, drive: str = "C:") -> ActionResult:
        command = f"vssadmin create shadow /for={drive} /quiet /errorlevel=0"
        ok, detail = self._run(command, requires_admin=True)
        return self._log(
            ActionResult("snapshot", drive, ok, self.dry_run, command, "", detail, requires_admin=True)
        )

    def start_honeypot_redirect(self, ip: str, *, listen_port: int = 8080, connect_port: int | None = None) -> ActionResult:
        """Redirige un attaquant vers le honeypot local (pas de capture du trafic global)."""

        port = connect_port or config.HONEYPOT_PORT
        command = (
            f"netsh interface portproxy add v4tov4 listenport={listen_port} listenaddress={ip} "
            f"connectport={port} connectaddress={config.HONEYPOT_HOST}"
        )
        undo = f"netsh interface portproxy delete v4tov4 listenport={listen_port} listenaddress={ip}"
        ok, detail = self._run(command, requires_admin=True)
        return self._log(
            ActionResult(
                "honeypot_redirect",
                f"{ip}:{listen_port}->{config.HONEYPOT_HOST}:{port}",
                ok,
                self.dry_run,
                command,
                undo,
                detail,
                requires_admin=True,
            )
        )

    # -------------------------------------------------------------- revert
    def revert_last(self) -> ActionResult | None:
        """Annule la derniere action journalisee possessing un `undo`."""

        entries: list[dict] = []
        try:
            with self.journal_path.open("r", encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if line:
                        try:
                            entries.append(json.loads(line))
                        except json.JSONDecodeError:
                            continue
        except OSError:
            return None
        for entry in reversed(entries):
            undo = entry.get("undo_command") or ""
            if not undo or entry.get("dry_run"):
                continue
            ok, detail = self._run(undo, requires_admin=bool(entry.get("requires_admin")))
            return self._log(
                ActionResult(
                    "revert",
                    str(entry.get("target", "")),
                    ok,
                    False,
                    undo,
                    "",
                    f"{detail} (undo de {entry.get('verb')})",
                )
            )
        return None
