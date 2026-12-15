"""Tests du moteur d'auto-escalade, des reflexes et du garde de ports."""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from python_soar.escalation import AutoEscalationEngine  # noqa: E402
from python_soar.port_guard import AutonomousPortGuard  # noqa: E402
from python_soar.reflex import CANARY_CONTENT, ReflexKillSwitchMonitor  # noqa: E402


def test_escalation_l1_to_l3_at_threshold():
    engine = AutoEscalationEngine(window_seconds=10.0, l1_threshold=3)
    assert engine.evaluate_level(1, key="a") == 1
    assert engine.evaluate_level(1, key="b") == 1
    assert engine.evaluate_level(1, key="c") == 3


def test_escalation_l2_to_l3_then_l4():
    engine = AutoEscalationEngine(window_seconds=10.0, l2_to_l3=2, l2_to_l4=3)
    assert engine.evaluate_level(2, key="1") == 2
    assert engine.evaluate_level(2, key="2") == 3
    assert engine.evaluate_level(2, key="3") == 4


def test_escalation_ignores_duplicate_key():
    engine = AutoEscalationEngine(window_seconds=10.0, l2_to_l3=2, l2_to_l4=3)
    assert engine.evaluate_level(2, key="same") == 2
    assert engine.evaluate_level(2, key="same") == 2
    assert engine.evaluate_level(2, key="other") == 3


def test_escalation_window_expires():
    engine = AutoEscalationEngine(window_seconds=0.05, l2_to_l3=2, l2_to_l4=3)
    engine.evaluate_level(2, key="1")
    time.sleep(0.08)
    assert engine.evaluate_level(2, key="2") == 2


class _Counters:
    def __init__(self, sent: int) -> None:
        self.bytes_sent = sent


def test_reflex_detects_sustained_exfiltration():
    values = iter([_Counters(0), _Counters(10**9), _Counters(2 * 10**9), _Counters(3 * 10**9)])
    monitor = ReflexKillSwitchMonitor(
        exfil_bytes_per_sec=1000,
        confirm_samples=2,
        canary_dirs=[],
        net_counters=lambda: next(values),
    )
    monitor.last_check = time.time()
    monitor.check_reflex_triggers()
    triggers = monitor.check_reflex_triggers()
    assert any(trigger.reason == "MASS_EXFILTRATION" for trigger in triggers)


def test_reflex_ignores_single_spike():
    values = iter([_Counters(0), _Counters(10**9), _Counters(10**9 + 1)])
    monitor = ReflexKillSwitchMonitor(
        exfil_bytes_per_sec=1000,
        confirm_samples=3,
        canary_dirs=[],
        net_counters=lambda: next(values),
    )
    monitor.last_check = time.time()
    monitor.check_reflex_triggers()
    triggers = monitor.check_reflex_triggers()
    assert not any(trigger.reason == "MASS_EXFILTRATION" for trigger in triggers)


def test_reflex_detects_canary_modification(tmp_path: Path):
    directory = tmp_path / "Documents"
    directory.mkdir()
    canary = directory / "!000_finance_keys_2026.xlsx"
    canary.write_bytes(CANARY_CONTENT)
    monitor = ReflexKillSwitchMonitor(canary_dirs=[directory], net_counters=lambda: _Counters(0))
    assert monitor.check_reflex_triggers() == []
    canary.write_bytes(b"ALTERE")
    triggers = monitor.check_reflex_triggers()
    assert triggers and triggers[0].reason == "CANARY_MODIFIED"
    assert triggers[0].level == 4


def test_reflex_detects_missing_canary(tmp_path: Path):
    directory = tmp_path / "Documents"
    directory.mkdir()
    canary = directory / "~zzz_recovery_seed.txt"
    canary.write_bytes(CANARY_CONTENT)
    monitor = ReflexKillSwitchMonitor(canary_dirs=[directory], net_counters=lambda: _Counters(0))
    canary.unlink()
    triggers = monitor.check_reflex_triggers()
    assert triggers and triggers[0].reason == "CANARY_MISSING"


def test_port_guard_rejects_unknown_mode():
    with pytest.raises(ValueError):
        AutonomousPortGuard(mode="aggressif")


def test_port_guard_reports_only_unauthorized_ports():
    guard = AutonomousPortGuard(mode="report", allowed_ports={8899, 9944})
    assert guard.mode == "report"
    assert 8899 in guard.allowed_ports
