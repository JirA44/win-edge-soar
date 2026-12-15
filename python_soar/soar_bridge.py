"""Orchestrateur SOAR : collecte -> decision -> action -> rehabilitation.

Boucle (par defaut 60 s) :
1. collecte des signaux (EDR local + security-guard + telemetrie swarm) ;
2. decision T0..T4 (`tiers.decide`) avec hysteresis et budget d'actions ;
3. execution des actions via l'actuateur (dry-run par defaut) ;
4. liberation automatique des actions expirees (phase P4) ;
5. journalisation complete (decisions + actions) sur D:.
"""

from __future__ import annotations

import argparse
import json
import socket
import time
from pathlib import Path

from . import config
from .actuator import Actuator
from .edr_probe import collect_signals, security_guard_signals
from .escalation import AutoEscalationEngine
from .port_guard import AutonomousPortGuard
from .reflex import ReflexKillSwitchMonitor
from .tiers import DefenseState, Signal, Verdict, decide


class SoarBridge:
    def __init__(
        self,
        *,
        enforce: bool = False,
        hard_mode: bool = False,
        state: DefenseState | None = None,
        actuator: Actuator | None = None,
        decision_log: Path | None = None,
        auto_killswitch: bool = False,
        port_guard_mode: str = "report",
        fast_interval: float = 0.05,
    ) -> None:
        config.ensure_dirs()
        self.enforce = enforce
        self.hard_mode = hard_mode
        self.state = state or DefenseState().load()
        self.actuator = actuator or Actuator(dry_run=not enforce)
        self.decision_log = Path(decision_log) if decision_log else Path(config.DECISION_LOG)
        self.auto_killswitch = auto_killswitch
        self.escalator = AutoEscalationEngine()
        self.port_guard = AutonomousPortGuard(mode=port_guard_mode)
        self.reflex = ReflexKillSwitchMonitor()
        self.fast_interval = fast_interval
        self.last_port_scan = 0.0
        self.reflex_log: list[dict] = []

    # ------------------------------------------------------------ collecte
    def collect(self) -> list[Signal]:
        signals = collect_signals()
        signals.extend(security_guard_signals())
        return signals

    # ------------------------------------------------------------ decision
    def evaluate(self, signals: list[Signal]) -> Verdict:
        verdict = decide(signals, hard_mode=self.hard_mode)
        return verdict

    # ------------------------------------------------------------- actions
    def _log_decision(self, verdict: Verdict, signals: list[Signal]) -> None:
        self.decision_log.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "ts": time.time(),
            "enforce": self.enforce,
            "tier": verdict.tier,
            "tier_name": verdict.tier_name,
            "reasons": list(verdict.reasons),
            "families": list(verdict.families),
            "proof_families": list(verdict.proof_families),
            "actions": list(verdict.actions),
            "requires_human": verdict.requires_human,
            "signals": [s.to_dict() for s in signals[:50]],
        }
        with self.decision_log.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, ensure_ascii=False) + "\n")

    def _targets(self, signals: list[Signal]) -> dict[str, str]:
        targets: dict[str, str] = {}
        for signal in signals:
            evidence = signal.evidence or {}
            if "pid" in evidence:
                targets.setdefault("pid", str(evidence["pid"]))
                targets.setdefault("process", str(evidence.get("process", "")))
            if "remote_ip" in evidence:
                targets.setdefault("ip", str(evidence["remote_ip"]))
            if "path" in evidence and signal.family in {"integrity", "malware"}:
                targets.setdefault("path", str(evidence["path"]))
            if "task_name" in evidence:
                targets.setdefault("task", str(evidence["task_name"]))
        return targets

    def apply(self, verdict: Verdict, signals: list[Signal]) -> list[dict]:
        results: list[dict] = []
        if verdict.tier < 2 or verdict.requires_human:
            return results
        if self.state.action_budget_exhausted():
            self._log_decision(verdict, signals)
            return [{"verb": "budget", "ok": False, "detail": "budget d'actions auto atteint"}]

        targets = self._targets(signals)
        if verdict.tier >= 2 and "pid" in targets:
            results.append(self.actuator.kill_process(int(targets["pid"]), name=targets.get("process", "")).to_dict())
        if verdict.tier >= 2 and "path" in targets:
            results.append(self.actuator.quarantine_file(targets["path"]).to_dict())
        if verdict.tier >= 2 and "task" in targets:
            results.append(self.actuator.disable_task(targets["task"]).to_dict())
        if verdict.tier >= 3 and "ip" in targets:
            results.append(self.actuator.block_ip(targets["ip"]).to_dict())
        if verdict.tier >= 3:
            results.append(self.actuator.cut_egress().to_dict())
            results.append(self.actuator.snapshot().to_dict())
        if verdict.tier >= 4:
            results.append(self.actuator.cut_wan().to_dict())
        if any(item.get("ok") for item in results):
            self.state.register_action()
        return results

    # ------------------------------------------------- reflexes autonomes
    def send_level(self, level: int, reason: str, **context) -> dict:
        """Transmet un ordre de confinement progressif (L1..L4) a l'actuateur Rust."""

        payload = {"level": int(level), "reason": reason}
        payload.update({key: value for key, value in context.items() if value is not None})
        entry = {"ts": time.time(), "level": level, "reason": reason, "dry_run": not self.enforce}
        try:
            with socket.create_connection(
                (config.RUST_ACTUATOR_HOST, config.RUST_ACTUATOR_PORT), timeout=0.3
            ) as sock:
                sock.sendall((json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8"))
                response = sock.recv(4096).decode("utf-8", errors="replace").strip()
            entry["response"] = response
        except OSError as error:
            entry["response"] = f"actuateur injoignable: {error}"
        self.reflex_log.append(entry)
        return entry

    def reflex_cycle(self) -> list[dict]:
        """Cycle reflexe rapide (50 ms) : reflexes L2/L4 + garde de ports."""

        results: list[dict] = []
        for trigger in self.reflex.check_reflex_triggers():
            level = trigger.level
            if level in (1, 2):
                level = self.escalator.evaluate_level(level, key=str(trigger.evidence.get("pid", "")))
            if level >= 4 and not (self.enforce and self.auto_killswitch):
                entry = {
                    "ts": time.time(),
                    "level": level,
                    "reason": trigger.reason,
                    "blocked": "auto_killswitch desactive",
                    "dry_run": True,
                }
            else:
                entry = self.send_level(
                    level,
                    trigger.reason,
                    target_pid=trigger.evidence.get("pid"),
                    target_ip=trigger.evidence.get("ip"),
                    exe_path=trigger.evidence.get("exe"),
                )
                entry["detail"] = trigger.detail
            results.append(entry)
            self._log_decision(
                Verdict(
                    tier=level,
                    tier_name=f"L{level}",
                    reasons=[f"{trigger.reason}: {trigger.detail}"],
                    families=[trigger.reason],
                    proof_families=[trigger.reason] if level >= 4 else [],
                    actions=[f"containment_L{level}"],
                    confidence="high",
                    requires_human=False,
                    independent_families=[trigger.reason],
                ),
                [],
            )
        now = time.time()
        if now - self.last_port_scan >= self.port_guard.check_interval:
            self.last_port_scan = now
            findings = self.port_guard.enforce_surface_policy()
            for finding in findings:
                results.append(
                    {
                        "ts": now,
                        "level": 1,
                        "reason": "PUBLIC_PORT_NOT_ALLOWED",
                        "detail": f"port {finding.port} ({finding.process})",
                        "dry_run": self.port_guard.mode != "block",
                    }
                )
        return results

    # ------------------------------------------------- rehabilitation (P4)
    def rehabilitate(self) -> list[dict]:
        released: list[dict] = []
        for key in self.state.expired_ledger():
            if key.startswith("ip:"):
                ip = key.split(":", 1)[1]
                released.append(self.actuator.unblock_ip(ip).to_dict())
            elif key == "egress":
                released.append(self.actuator.restore_egress().to_dict())
            elif key == "wan":
                released.append(self.actuator.restore_wan().to_dict())
            self.state.ledger.pop(key, None)
        return released

    # ------------------------------------------------------------- cycle
    def run_once(self) -> dict:
        signals = self.collect()
        verdict = self.evaluate(signals)
        tier = self.state.apply_tier(verdict.tier)
        effective = Verdict(
            tier=tier,
            tier_name=verdict.tier_name if tier == verdict.tier else "HOLD",
            reasons=verdict.reasons,
            families=verdict.families,
            proof_families=verdict.proof_families,
            actions=verdict.actions,
            confidence=verdict.confidence,
            requires_human=verdict.requires_human,
            independent_families=verdict.independent_families,
        )
        actions = self.apply(effective, signals)
        released = self.rehabilitate()
        self.state.last_verdict = effective.to_dict()
        self.state.save()
        self._log_decision(effective, signals)
        return {
            "ts": time.time(),
            "tier": effective.tier,
            "tier_name": effective.tier_name,
            "signals": len(signals),
            "families": list(effective.families),
            "reasons": list(effective.reasons),
            "actions": actions,
            "released": released,
            "dry_run": not self.enforce,
        }

    def run_forever(self, interval: int = config.CYCLE_SECONDS) -> None:
        print(f"[soar] demarrage - interval={interval}s enforce={self.enforce}")
        last_cycle = 0.0
        while True:
            try:
                now = time.time()
                if now - last_cycle >= interval:
                    last_cycle = now
                    summary = self.run_once()
                    print(
                        f"[soar] tier={summary['tier']} signaux={summary['signals']} "
                        f"actions={len(summary['actions'])} dry_run={summary['dry_run']}"
                    )
                for event in self.reflex_cycle():
                    print(
                        f"[soar/reflex] L{event.get('level')} {event.get('reason')} "
                        f"{event.get('detail', '')} {event.get('response', '')}"
                    )
            except Exception as exc:  # pragma: no cover - boucle de service
                print(f"[soar] erreur cycle: {exc}")
            time.sleep(self.fast_interval)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Orchestrateur SOAR (autonomous defense)")
    parser.add_argument("--enforce", action="store_true", help="execute reellement les actions")
    parser.add_argument("--hard-mode", action="store_true", help="autorise la coupure WAN sans validation humaine")
    parser.add_argument(
        "--auto-killswitch",
        action="store_true",
        help="autorise le kill-switch reflexe L4 (exfiltration, ransomware, canary)",
    )
    parser.add_argument(
        "--port-guard",
        choices=("report", "block"),
        default="report",
        help="politique de surface : report (defaut) ou block",
    )
    parser.add_argument("--interval", type=int, default=config.CYCLE_SECONDS)
    parser.add_argument("--fast-interval", type=float, default=0.05)
    parser.add_argument("--once", action="store_true", help="un seul cycle puis sortie")
    parser.add_argument("--json", action="store_true", help="sortie JSON")
    args = parser.parse_args(argv)

    bridge = SoarBridge(
        enforce=args.enforce,
        hard_mode=args.hard_mode,
        auto_killswitch=args.auto_killswitch,
        port_guard_mode=args.port_guard,
        fast_interval=args.fast_interval,
    )
    if args.once:
        summary = bridge.run_once()
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0
    bridge.run_forever(args.interval)
    return 0
    bridge.run_forever(args.interval)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
