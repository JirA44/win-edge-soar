"""Exercice d'escalade progressive en mode DRY-RUN strict.

Aucune regle de pare-feu n'est modifiee, aucune interface n'est desactivee :
l'exercice montre uniquement les decisions, les promotions automatiques et la
latence de calcul. Lancer avec :

    python -m python_soar.test_escalation_drill
    python -m python_soar.cli drill
"""

from __future__ import annotations

import time

from .escalation import AutoEscalationEngine
from .nat_detector import NatReputationGuard


class DryRunSOARSimulator:
    def __init__(self, escalator: AutoEscalationEngine | None = None) -> None:
        self.escalator = escalator or AutoEscalationEngine(window_seconds=10.0)
        self.nat_guard = NatReputationGuard()
        self.timeline: list[dict] = []

    def dispatch(self, base_level: int, description: str, **context) -> int:
        start = time.perf_counter()
        key = str(context.get("target_pid") or context.get("target_ip") or "")
        effective = self.escalator.evaluate_level(base_level, key=key)
        latency_ms = (time.perf_counter() - start) * 1000.0
        tag = f"[DRY-RUN | {latency_ms:.3f} ms]"
        if effective > base_level:
            print(f"{tag} {description} -> AUTO-ESCALADE L{base_level} => L{effective} | {context}")
        else:
            print(f"{tag} {description} -> Confinement L{effective} | {context}")
        self.timeline.append(
            {
                "base_level": base_level,
                "effective_level": effective,
                "description": description,
                "latency_ms": latency_ms,
                "context": context,
            }
        )
        return effective


def run_full_drill() -> dict:
    simulator = DryRunSOARSimulator()
    print("=== EXERCICE DE SIMULATION : ESCALADE PROGRESSIVE (L1 -> L4) ===\n")

    print("--- Phase 0 : trafic legitime derriere un NAT partage ---")
    nat_ip = "193.52.10.45"
    for fingerprint in (
        "t13d1500_chrome131",
        "t13d1400_firefox133",
        "t13d1700_safari18",
        "t13d1300_edge131",
        "t13d1200_android",
    ):
        simulator.nat_guard.record_handshake(nat_ip, fingerprint)
    adjusted = simulator.nat_guard.adjust_tier_for_nat(nat_ip, 3)
    print(f"[NAT GUARD] IP {nat_ip} proposee en T3 -> attenuee a T{adjusted}\n")
    time.sleep(0.2)

    print("--- Phase 1 : essaim de bots (T3) -> L1 ---")
    simulator.dispatch(1, "Bot detecte (familles C1+C2)", target_ip="45.155.205.12")
    time.sleep(0.2)

    print("\n--- Phase 2 : exploit applicatif -> L2 ---")
    simulator.dispatch(2, "node.exe a lance powershell.exe", target_pid=4812, exe_path=r"C:\app\node.exe")
    time.sleep(0.2)
    simulator.dispatch(2, "node.exe a lance certutil.exe", target_pid=4904, exe_path=r"C:\app\node.exe")
    time.sleep(0.2)

    print("\n--- Phase 3 : compromission en chaine (< 10 s) -> auto-escalade L3 ---")
    simulator.dispatch(2, "node.exe a lance cmd.exe", target_pid=5110, exe_path=r"C:\app\node.exe")
    time.sleep(0.2)

    print("\n--- Phase 4 : fichier temoin canary altere -> L4 ---")
    simulator.dispatch(4, "TRIPWIRE CANARY DECLENCHE", reason="CANARY_MODIFIED")

    print("\n=== FIN DE L'EXERCICE : CHAINE DE REACTION VALIDEE ===")
    return {"timeline": simulator.timeline, "escalator": simulator.escalator.snapshot()}


def main() -> int:
    run_full_drill()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
