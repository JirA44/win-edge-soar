"""CLI du runtime SOAR : scan, decision, simulation, audit, honeypot, daemon."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import time
from pathlib import Path

from . import config
from .actuator import Actuator
from .edr_probe import collect_signals, security_guard_signals
from .soar_bridge import SoarBridge
from .tiers import DefenseState, Signal, decide

SCENARIOS = {
    "calme": [],
    "scanner_unique": [
        Signal(family="network_behaviour", confidence="medium", detail="scraping detecte", evidence={"remote_ip": "203.0.113.10"})
    ],
    "deux_familles_sans_preuve": [
        Signal(family="network_behaviour", confidence="medium", detail="scraping", evidence={"remote_ip": "203.0.113.10"}),
        Signal(family="exposure", confidence="medium", detail="port ouvert"),
    ],
    "deux_familles_avec_preuve": [
        Signal(family="network_behaviour", confidence="medium", detail="scraping", evidence={"remote_ip": "203.0.113.10"}),
        Signal(family="integrity", confidence="high", detail="fichier critique modifie", evidence={"path": r"C:\Temp\evil.exe"}),
    ],
    "malware_seul": [
        Signal(family="malware", confidence="high", detail="Defender detecte un trojan", evidence={"path": r"C:\Temp\evil.exe"}),
    ],
    "ransomware": [
        Signal(family="ransomware", confidence="high", detail="ecriture massive", evidence={"pid": 4242, "process": "evil.exe"}),
        Signal(family="persistence", confidence="medium", detail="nouvelle tache"),
    ],
}


def _load_audit_module():
    import importlib.util
    import os

    candidates = []
    env_path = os.environ.get("SOAR_AUDIT_SCRIPT")
    if env_path:
        candidates.append(Path(env_path))
    candidates.append(Path(r"D:\Code\win11-sec-audit\audit_win11.py"))
    for candidate in candidates:
        if candidate.exists():
            spec = importlib.util.spec_from_file_location("win11_sec_audit", candidate)
            module = importlib.util.module_from_spec(spec)
            import sys

            sys.modules[spec.name] = module
            spec.loader.exec_module(module)
            return module
    return None


def cmd_scan(args: argparse.Namespace) -> int:
    signals = collect_signals()
    guard = security_guard_signals()
    payload = {
        "ts": time.time(),
        "edr_signals": [s.to_dict() for s in signals],
        "guard_signals": [s.to_dict() for s in guard],
    }
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"EDR : {len(signals)} signal(s)")
        for signal in signals:
            print(f" - [{signal.family}/{signal.confidence}] {signal.detail}")
        print(f"security-guard : {len(guard)} signal(s)")
        for signal in guard:
            print(f" - [{signal.family}/{signal.confidence}] {signal.detail}")
    return 0


def cmd_simulate(args: argparse.Namespace) -> int:
    names = args.scenario if args.scenario else list(SCENARIOS)
    rows = []
    for name in names:
        signals = SCENARIOS[name]
        verdict = decide(signals, hard_mode=args.hard_mode)
        rows.append(
            {
                "scenario": name,
                "tier": verdict.tier,
                "tier_name": verdict.tier_name,
                "families": list(verdict.families),
                "proof": list(verdict.proof_families),
                "actions": list(verdict.actions),
                "requires_human": verdict.requires_human,
                "reasons": list(verdict.reasons),
            }
        )
    if args.json:
        print(json.dumps(rows, indent=2, ensure_ascii=False))
    else:
        for row in rows:
            print(f"{row['scenario']:<26} T{row['tier']} {row['tier_name']:<18} {row['reasons']}")
    return 0


def cmd_once(args: argparse.Namespace) -> int:
    bridge = SoarBridge(enforce=args.enforce, hard_mode=args.hard_mode)
    summary = bridge.run_once()
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    bridge = SoarBridge(enforce=args.enforce, hard_mode=args.hard_mode)
    bridge.run_forever(args.interval)
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    state = DefenseState().load()
    print(json.dumps(state.last_verdict or {"tier": state.tier}, indent=2, ensure_ascii=False))
    return 0


def cmd_revert(args: argparse.Namespace) -> int:
    actuator = Actuator(dry_run=args.dry_run)
    result = actuator.revert_last()
    if result is None:
        print("Aucune action annulable trouvee dans le journal")
        return 1
    print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    module = _load_audit_module()
    if module is None:
        print(
            "Module d'audit introuvable : clone win11-sec-audit et renseigne "
            "SOAR_AUDIT_SCRIPT (ou place-le dans D:\\Code\\win11-sec-audit)."
        )
        return 2
    DEFAULT_PROJECTS = module.DEFAULT_PROJECTS
    pc_report = module.audit_pc()
    project_report = module.audit_projects(DEFAULT_PROJECTS) if args.projects else []
    json_path, md_path = module.write_reports(pc_report, project_report)
    print(f"Score poste : {pc_report['score']}/100")
    for finding in pc_report["weaknesses"]:
        print(f" - [{finding['severity']}] {finding['control']}: {finding['detail']} -> {finding['fix']}")
    for project in project_report:
        print(f" - projet {project['project']}: {project['score']}/100")
    print(f"Rapports : {json_path} | {md_path}")
    return 0


def cmd_anon(args: argparse.Namespace) -> int:
    from .anon_features import export_jsonl, export_npz, sessions_from_access_log

    sessions = sessions_from_access_log(Path(args.log))
    out_dir = Path(args.out_dir)
    jsonl_path = export_jsonl(sessions, out_dir / f"{args.stem}.jsonl")
    npz_path = export_npz(sessions, out_dir / f"{args.stem}.npz")
    print(f"{len(sessions)} session(s) anonymisee(s) -> {jsonl_path} | {npz_path}")
    return 0


def cmd_honeypot(args: argparse.Namespace) -> int:
    from .honeypot import main as honeypot_main

    argv = ["--host", args.host, "--port", str(args.port), "--tarpit", str(args.tarpit)]
    return honeypot_main(argv)


def cmd_drill(args: argparse.Namespace) -> int:
    from .test_escalation_drill import run_full_drill

    payload = run_full_drill()
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0


def cmd_canary(args: argparse.Namespace) -> int:
    from .reflex import CANARY_CONTENT, CANARY_NAMES

    profile = Path(os.environ.get("USERPROFILE", r"C:\Users\Public"))
    directories = [profile / "Documents", profile / "Desktop"]
    deployed: list[str] = []
    for directory in directories:
        if not directory.exists():
            continue
        for name in CANARY_NAMES:
            path = directory / name
            if args.remove:
                if path.exists():
                    path.unlink()
                    deployed.append(f"supprime: {path}")
                continue
            path.write_bytes(CANARY_CONTENT)
            subprocess.run(["attrib", "+h", str(path)], capture_output=True, check=False)
            deployed.append(str(path))
    print(json.dumps({"canaries": deployed, "mode": "remove" if args.remove else "deploy"}, indent=2))
    return 0


def cmd_ports(args: argparse.Namespace) -> int:
    from .port_guard import AutonomousPortGuard

    guard = AutonomousPortGuard(mode="report")
    findings = guard.enforce_surface_policy()
    payload = {
        "mode": guard.mode,
        "allowed_ports": sorted(guard.allowed_ports),
        "findings": [item.to_dict() for item in findings],
    }
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0


def cmd_reflex(args: argparse.Namespace) -> int:
    from .reflex import ReflexKillSwitchMonitor

    monitor = ReflexKillSwitchMonitor()
    triggers = monitor.check_reflex_triggers()
    print(
        json.dumps(
            [
                {
                    "level": trigger.level,
                    "reason": trigger.reason,
                    "detail": trigger.detail,
                    "evidence": trigger.evidence,
                }
                for trigger in triggers
            ],
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="soar", description="Runtime SOAR Windows 11")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="collecte EDR + security-guard")
    scan.add_argument("--json", action="store_true")
    scan.set_defaults(func=cmd_scan)

    simulate = sub.add_parser("simulate", help="simule l'echelle de decision sur des scenarios")
    simulate.add_argument("--scenario", nargs="*", choices=list(SCENARIOS))
    simulate.add_argument("--hard-mode", action="store_true")
    simulate.add_argument("--json", action="store_true")
    simulate.set_defaults(func=cmd_simulate)

    once = sub.add_parser("once", help="un cycle SOAR complet")
    once.add_argument("--enforce", action="store_true")
    once.add_argument("--hard-mode", action="store_true")
    once.set_defaults(func=cmd_once)

    run = sub.add_parser("run", help="boucle SOAR continue")
    run.add_argument("--enforce", action="store_true")
    run.add_argument("--hard-mode", action="store_true")
    run.add_argument("--interval", type=int, default=config.CYCLE_SECONDS)
    run.set_defaults(func=cmd_run)

    status = sub.add_parser("status", help="etat courant du SOAR")
    status.set_defaults(func=cmd_status)

    revert = sub.add_parser("revert", help="annule la derniere action journalisee")
    revert.add_argument("--dry-run", action="store_true")
    revert.set_defaults(func=cmd_revert)

    audit = sub.add_parser("audit", help="audit poste + projets")
    audit.add_argument("--projects", action="store_true")
    audit.set_defaults(func=cmd_audit)

    anon = sub.add_parser("anon", help="export de features anonymisees (RGPD)")
    anon.add_argument("log", help="log d'acces nginx/caddy")
    anon.add_argument("--out-dir", default=".")
    anon.add_argument("--stem", default="anonymized")
    anon.set_defaults(func=cmd_anon)

    honey = sub.add_parser("honeypot", help="honeypot T3 local")
    honey.add_argument("--host", default=config.HONEYPOT_HOST)
    honey.add_argument("--port", type=int, default=config.HONEYPOT_PORT)
    honey.add_argument("--tarpit", type=float, default=4.0)
    honey.set_defaults(func=cmd_honeypot)

    drill = sub.add_parser("drill", help="exercice d'escalade progressive (dry-run)")
    drill.add_argument("--json", action="store_true")
    drill.set_defaults(func=cmd_drill)

    canary = sub.add_parser("canary", help="deploie ou retire les fichiers temoins anti-ransomware")
    canary.add_argument("--remove", action="store_true", help="retire les fichiers temoins")
    canary.set_defaults(func=cmd_canary)

    ports = sub.add_parser("ports", help="liste les ports publiquement exposes non autorises")
    ports.set_defaults(func=cmd_ports)

    reflex = sub.add_parser("reflex", help="declenche les capteurs reflexes (exfiltration, ransomware, canary)")
    reflex.set_defaults(func=cmd_reflex)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
