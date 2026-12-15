"""Garde autonome de la surface d'attaque : controle des ports en ecoute.

Le garde fonctionne en deux modes :
- `report` (defaut) : signale les ports publiquement exposes qui ne sont pas
  explicitement autorises ; aucune regle de pare-feu n'est creee ;
- `block` : cree une regle firewall bloquant en entree pour chaque port non
  autorise.

Le mode `block` est dangerous sur une machine de production : tout service
non declare (Ollama, Gitea, PostgreSQL, tableaux de bord) devient injoignable.
La liste blanche est donc explicite, chargee depuis `config.py`, completable
par un fichier JSON, et le mode par defaut reste `report`.
"""

from __future__ import annotations

import json
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

try:  # pragma: no cover
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]


DEFAULT_ALLOWED_PORTS = (
    80,
    443,
    8080,
    8899,  # honeypot T3 local
    9944,  # actuateur Rust local
)

SYSTEM_WHITELIST = {"system", "svchost.exe", "lsass.exe", "services.exe", "system idle process"}


@dataclass
class PortFinding:
    port: int
    process: str
    pid: int | None
    address: str

    def to_dict(self) -> dict:
        return {"port": self.port, "process": self.process, "pid": self.pid, "address": self.address}


class AutonomousPortGuard:
    def __init__(
        self,
        *,
        mode: str = "report",
        allowed_ports: set[int] | None = None,
        allowlist_file: Path | None = None,
        check_interval: float = 1.0,
    ) -> None:
        if mode not in {"report", "block"}:
            raise ValueError(f"mode inconnu: {mode}")
        self.mode = mode
        self.allowed_ports = set(allowed_ports or DEFAULT_ALLOWED_PORTS)
        if allowlist_file and Path(allowlist_file).exists():
            payload = json.loads(Path(allowlist_file).read_text(encoding="utf-8"))
            self.allowed_ports.update(int(port) for port in payload.get("ports", []))
        self.check_interval = check_interval
        self.blocked_ports: set[int] = set()
        self.findings: list[PortFinding] = []

    # ------------------------------------------------------------- helpers
    @staticmethod
    def _process_name(pid: int | None) -> str:
        if psutil is None or not pid:
            return "system"
        try:
            return psutil.Process(pid).name().lower()
        except Exception:
            return "unknown"

    def _lock_port(self, port: int, process_name: str) -> bool:
        rule = f"AutoGuard_BlockPort_{port}"
        command = (
            f"New-NetFirewallRule -DisplayName '{rule}' -Direction Inbound -LocalPort {port} "
            "-Protocol TCP -Action Block -Profile Any -ErrorAction SilentlyContinue"
        )
        try:
            completed = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            return completed.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    # --------------------------------------------------------------- cycle
    def enforce_surface_policy(self) -> list[PortFinding]:
        """Inspecte les sockets en ecoute et applique la politique de surface."""

        findings: list[PortFinding] = []
        if psutil is None:
            return findings
        for connection in psutil.net_connections(kind="inet"):
            if connection.status != "LISTEN" or not connection.laddr:
                continue
            address = connection.laddr.ip
            if address not in ("0.0.0.0", "::"):
                continue
            port = int(connection.laddr.port)
            if port in self.allowed_ports or port in self.blocked_ports:
                continue
            process_name = self._process_name(connection.pid)
            if process_name in SYSTEM_WHITELIST and port >= 49152:
                continue
            finding = PortFinding(port=port, process=process_name, pid=connection.pid, address=address)
            findings.append(finding)
            if self.mode == "block":
                if self._lock_port(port, process_name):
                    self.blocked_ports.add(port)
        self.findings.extend(findings)
        return findings

    def snapshot(self) -> dict:
        return {
            "mode": self.mode,
            "allowed_ports": sorted(self.allowed_ports),
            "blocked_ports": sorted(self.blocked_ports),
            "findings": [item.to_dict() for item in self.findings[-100:]],
        }


def main() -> int:  # pragma: no cover - execution manuelle
    guard = AutonomousPortGuard(mode="report")
    print("[AUTO-PORT-GUARD] surveillance active (mode report)")
    while True:
        for finding in guard.enforce_surface_policy():
            print(f"[AUTO-PORT-GUARD] port {finding.port} expose par {finding.process} (pid={finding.pid})")
        time.sleep(guard.check_interval)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
