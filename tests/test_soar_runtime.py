"""Tests du runtime SOAR : decision, hysteresis, actuateur, bridge, honeypot."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from python_soar import config  # noqa: E402
from python_soar.actuator import Actuator  # noqa: E402
from python_soar.honeypot import extract_signatures  # noqa: E402
from python_soar.nat_detector import NatReputationGuard  # noqa: E402
from python_soar.soar_bridge import SoarBridge  # noqa: E402
from python_soar.swarm_adapter import Session, build_dataset, sessions_from_access_log  # noqa: E402
from python_soar.tiers import DefenseState, Signal, decide  # noqa: E402


# ------------------------------------------------------------------ decision
def test_no_signal_is_tier0():
    verdict = decide([])
    assert verdict.tier == 0
    assert verdict.actions == ("journal_only",)


def test_single_soft_family_stays_observational():
    verdict = decide([Signal(family="network_behaviour", confidence="medium")])
    assert verdict.tier == 0
    assert "kill_process" not in verdict.actions


def test_two_soft_families_without_proof_stay_tier1():
    verdict = decide(
        [
            Signal(family="network_behaviour", confidence="medium"),
            Signal(family="exposure", confidence="medium"),
        ]
    )
    assert verdict.tier == 1
    assert "kill_process" not in verdict.actions


def test_single_proof_family_contains_subject_only():
    verdict = decide([Signal(family="malware", confidence="high")])
    assert verdict.tier == 2
    assert "cut_wan" not in verdict.actions


def test_proof_plus_second_family_escalates_to_perimeter():
    verdict = decide(
        [
            Signal(family="malware", confidence="high"),
            Signal(family="network_behaviour", confidence="medium"),
        ]
    )
    assert verdict.tier == 3
    assert "block_ip" in verdict.actions


def test_ransomware_requires_human_confirmation():
    verdict = decide([Signal(family="ransomware", confidence="high")])
    assert verdict.tier == 4
    assert verdict.requires_human is True


def test_hard_mode_allows_wan_cut():
    verdict = decide([Signal(family="ransomware", confidence="high")], hard_mode=True)
    assert verdict.tier == 4
    assert verdict.requires_human is False


def test_low_confidence_signal_is_ignored():
    verdict = decide([Signal(family="malware", confidence="low")])
    assert verdict.tier == 0


# ----------------------------------------------------------------- hysteresi
def test_state_does_not_downgrade_before_quiet_period():
    state = DefenseState(path=Path("state_test.json"), quiet_seconds=180)
    state.tier = 3
    state.last_signal_ts = 1000.0
    assert state.apply_tier(1, now=1100.0) == 3
    assert state.apply_tier(1, now=1300.0) == 1


def test_state_escalates_immediately():
    state = DefenseState(path=Path("state_test.json"))
    assert state.apply_tier(3, now=2000.0) == 3


def test_action_budget_blocks_further_actions():
    state = DefenseState(path=Path("state_test.json"))
    for index in range(config.MAX_AUTO_ACTIONS):
        state.register_action(now=1000.0 + index)
    assert state.action_budget_exhausted(now=1010.0) is True


def test_ledger_expiration():
    state = DefenseState(path=Path("state_test.json"))
    state.set_ledger("ip:1.2.3.4", ttl_seconds=10, now=1000.0)
    assert "ip:1.2.3.4" not in state.expired_ledger(now=1005.0)
    assert "ip:1.2.3.4" in state.expired_ledger(now=1015.0)


# ---------------------------------------------------------------- actuateur
def test_actuator_dry_run_does_not_execute(tmp_path, monkeypatch):
    calls: list[list[str]] = []

    def fake_run(args, **kwargs):  # pragma: no cover - ne doit pas etre appele
        calls.append(args)
        raise AssertionError("commande executee en dry-run")

    monkeypatch.setattr("python_soar.actuator.subprocess.run", fake_run)
    journal = tmp_path / "actions.jsonl"
    actuator = Actuator(dry_run=True, journal_path=journal)
    result = actuator.block_ip("203.0.113.5")
    assert result.ok is True
    assert result.dry_run is True
    assert calls == []
    entry = json.loads(journal.read_text(encoding="utf-8").splitlines()[0])
    assert entry["undo_command"]
    assert "Remove-NetFirewallRule" in entry["undo_command"]


def test_actuator_refuses_protected_process(tmp_path):
    actuator = Actuator(dry_run=True, journal_path=tmp_path / "actions.jsonl")
    result = actuator.kill_process(1234, name="explorer.exe")
    assert result.ok is False
    assert "protege" in result.detail


def test_actuator_refuses_protected_task(tmp_path):
    actuator = Actuator(dry_run=True, journal_path=tmp_path / "actions.jsonl")
    result = actuator.disable_task("MicrosoftDefender")
    assert result.ok is False


def test_actuator_refuses_protected_path(tmp_path):
    actuator = Actuator(dry_run=True, journal_path=tmp_path / "actions.jsonl")
    result = actuator.quarantine_file(r"C:\Windows\System32\drivers\etc\hosts")
    assert result.ok is False


def test_actuator_quarantine_moves_file(tmp_path, monkeypatch):
    source = tmp_path / "payload.exe"
    source.write_bytes(b"malicious")
    monkeypatch.setattr(config, "QUARANTINE_DIR", tmp_path / "quarantine")
    actuator = Actuator(dry_run=False, journal_path=tmp_path / "actions.jsonl")
    result = actuator.quarantine_file(str(source))
    assert result.ok is True
    assert not source.exists()
    assert list((tmp_path / "quarantine").iterdir())


# ------------------------------------------------------------------- bridge
def test_bridge_run_once_in_dry_run(tmp_path, monkeypatch):
    signals = [
        Signal(family="malware", confidence="high", detail="test", evidence={"pid": 999, "process": "evil.exe"}),
        Signal(family="network_behaviour", confidence="medium", detail="test", evidence={"remote_ip": "203.0.113.9"}),
    ]
    monkeypatch.setattr("python_soar.soar_bridge.collect_signals", lambda: list(signals))
    monkeypatch.setattr("python_soar.soar_bridge.security_guard_signals", lambda *a, **k: [])
    decision_log = tmp_path / "decisions.jsonl"
    bridge = SoarBridge(
        enforce=False,
        state=DefenseState(path=tmp_path / "state.json"),
        actuator=Actuator(dry_run=True, journal_path=tmp_path / "actions.jsonl"),
        decision_log=decision_log,
    )
    summary = bridge.run_once()
    assert summary["tier"] == 3
    assert summary["dry_run"] is True
    assert any(action["verb"] == "kill_process" for action in summary["actions"])
    assert decision_log.exists()


def test_bridge_does_not_act_without_proof(tmp_path, monkeypatch):
    signals = [Signal(family="network_behaviour", confidence="medium", detail="scan")]
    monkeypatch.setattr("python_soar.soar_bridge.collect_signals", lambda: list(signals))
    monkeypatch.setattr("python_soar.soar_bridge.security_guard_signals", lambda *a, **k: [])
    bridge = SoarBridge(
        enforce=False,
        state=DefenseState(path=tmp_path / "state.json"),
        actuator=Actuator(dry_run=True, journal_path=tmp_path / "actions.jsonl"),
        decision_log=tmp_path / "decisions.jsonl",
    )
    summary = bridge.run_once()
    assert summary["tier"] == 0
    assert summary["actions"] == []


# ----------------------------------------------------------------- honeypot
def test_signature_extraction():
    assert "sqli_union_select" in extract_signatures("GET /?id=1 UNION SELECT password FROM users")
    assert "command_shell" in extract_signatures("cmd.exe /c whoami")
    assert extract_signatures("GET /index.html") == []


def test_honeypot_captures_payload(tmp_path, monkeypatch):
    monkeypatch.setattr("python_soar.honeypot.CAPTURE_FILE", tmp_path / "captures.jsonl")
    from python_soar import honeypot

    async def scenario():
        server = await honeypot.serve("127.0.0.1", 0, tarpit_seconds=0.0)
        port = server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"GET /?id=1 UNION SELECT 1 HTTP/1.1\r\n\r\n")
        await writer.drain()
        await reader.read(1024)
        writer.close()
        await asyncio.sleep(0.2)
        server.close()
        await server.wait_closed()

    asyncio.run(scenario())
    captures = (tmp_path / "captures.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert captures
    assert "sqli_union_select" in captures[0]


# -------------------------------------------------------------- swarm adapter
def test_build_dataset_shapes():
    pytest.importorskip("swarm_defense.traffic", reason="moteur isp-ai-swarm-defense absent")
    sessions = [
        Session(ip="1.2.3.4", requests=[{"t": 1.0, "status": 200, "bytes": 100, "asset": True}, {"t": 1.5, "status": 404, "bytes": 20}]),
        Session(ip="5.6.7.8", requests=[{"t": 2.0, "status": 200, "bytes": 10}]),
    ]
    dataset = build_dataset(sessions)
    assert dataset.n_sessions == 2
    assert dataset.n_requests == 3
    assert dataset.request_offsets.tolist() == [0, 2, 3]


def test_sessions_from_access_log(tmp_path):
    log = tmp_path / "access.log"
    log.write_text(
        "203.0.113.7 - - [15/Dec/2026:01:00:00 +0100] \"GET /a HTTP/1.1\" 200 512 \"-\" \"Mozilla/5.0\"\n",
        encoding="utf-8",
    )
    sessions = sessions_from_access_log(log)
    assert sessions and sessions[0].ip == "203.0.113.7"


# ------------------------------------------------------------------- audit
def test_audit_projects_on_temp_repo(tmp_path):
    audit_script = Path(r"D:\Code\win11-sec-audit\audit_win11.py")
    if not audit_script.exists():
        pytest.skip("win11-sec-audit absent")
    import importlib.util

    spec = importlib.util.spec_from_file_location("win11_sec_audit", audit_script)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    (tmp_path / "README.md").write_text("x", encoding="utf-8")
    (tmp_path / ".gitignore").write_text("x", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    results = module.audit_projects({"demo": tmp_path})
    assert results[0]["status"] == "present"
    assert 0 <= results[0]["score"] <= 100


# --------------------------------------------------------------- NAT guard
def test_nat_guard_downgrades_only_high_entropy_ips():
    guard = NatReputationGuard(min_sessions_for_nat=4, entropy_threshold=1.2)
    for index in range(4):
        guard.record_handshake("203.0.113.10", f"ja4_{index}")
    assert guard.looks_like_nat("203.0.113.10") is True
    assert guard.adjust_tier_for_nat("203.0.113.10", 3) == 1


def test_nat_guard_keeps_homogeneous_proxy_verdict():
    guard = NatReputationGuard(min_sessions_for_nat=4, entropy_threshold=1.2)
    for _ in range(10):
        guard.record_handshake("198.51.100.5", "ja4_same")
    assert guard.looks_like_nat("198.51.100.5") is False
    assert guard.adjust_tier_for_nat("198.51.100.5", 3) == 3


def test_nat_guard_needs_minimum_sessions():
    guard = NatReputationGuard(min_sessions_for_nat=5)
    guard.record_handshake("192.0.2.1", "ja4_a")
    assert guard.looks_like_nat("192.0.2.1") is False


# --------------------------------------------------- anonymised exporter
def test_anonymised_export_never_stores_ip(tmp_path):
    from python_soar.anon_features import export_jsonl, sessions_from_access_log

    log = tmp_path / "access.log"
    log.write_text(
        "203.0.113.7 - - [15/Dec/2026:01:00:00 +0100] \"GET /a HTTP/1.1\" 200 512 \"-\" \"Mozilla/5.0\"\n"
        "203.0.113.7 - - [15/Dec/2026:01:00:02 +0100] \"GET /b HTTP/1.1\" 404 20 \"-\" \"Mozilla/5.0\"\n",
        encoding="utf-8",
    )
    sessions = sessions_from_access_log(log)
    assert sessions and sessions[0].request_count == 2
    assert "203.0.113.7" not in sessions[0].session_hash
    out = export_jsonl(sessions, tmp_path / "anon.jsonl")
    assert "203.0.113.7" not in out.read_text(encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
