"""Moteur de decision : echelle de reaction hote T0..T4.

Discipline antiswarm appliquee au cote hote :
- on ne declenche jamais une action destructive a partir d'une seule famille
  de signaux "souples" ;
- une action de confinement exige soit deux familles independantes dont une
  famille de preuve, soit une seule famille de preuve ;
- le declassement (rehabilitation) n'a lieu qu'apres une periode de calme
  sans nouvelle preuve (phase P4) ;
- un budget d'actions auto limite dans le temps evite l'auto-deni de service.
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import config

TIER_NAMES = {
    0: "OBSERVE",
    1: "MONITOR",
    2: "CONTAIN_SUBJECT",
    3: "PERIMETER_AND_HOST",
    4: "WAN_CUT",
}

PROOF_FAMILIES = frozenset({"malware", "ransomware", "integrity", "exfiltration"})

CONFIDENCE_WEIGHT = {"low": 0.25, "medium": 0.6, "high": 1.0}

TIER_ACTIONS = {
    0: ("journal_only",),
    1: ("increase_sampling", "preserve_evidence"),
    2: ("kill_process", "quarantine_file", "disable_persistence", "preserve_evidence"),
    3: ("block_ip", "cut_egress", "snapshot", "preserve_evidence"),
    4: ("cut_wan", "snapshot", "preserve_evidence"),
}


@dataclass(frozen=True)
class Signal:
    """Une observation de securite, independente de la source qui l'a produite."""

    family: str
    confidence: str = "medium"
    detail: str = ""
    evidence: dict = field(default_factory=dict)
    source: str = "edr"
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Verdict:
    tier: int
    tier_name: str
    reasons: tuple[str, ...]
    families: tuple[str, ...]
    proof_families: tuple[str, ...]
    actions: tuple[str, ...]
    confidence: float
    requires_human: bool
    independent_families: int

    def to_dict(self) -> dict:
        data = asdict(self)
        data["reasons"] = list(self.reasons)
        data["families"] = list(self.families)
        data["proof_families"] = list(self.proof_families)
        data["actions"] = list(self.actions)
        return data


def decide(signals: list[Signal], *, hard_mode: bool = False) -> Verdict:
    """Convertit une liste de signaux en verdict T0..T4."""

    accepted = [s for s in signals if s.confidence in CONFIDENCE_WEIGHT]
    strong = [s for s in accepted if s.confidence != "low"]
    families = tuple(sorted({s.family for s in strong}))
    proof = tuple(sorted(families_set := {s.family for s in strong if s.family in PROOF_FAMILIES}))
    score = round(sum(CONFIDENCE_WEIGHT[s.confidence] for s in strong), 3)
    independent = len(families)

    reasons: list[str] = []
    if not strong:
        reasons.append("aucun signal exploitable")
        return Verdict(
            tier=0,
            tier_name=TIER_NAMES[0],
            reasons=tuple(reasons),
            families=(),
            proof_families=(),
            actions=TIER_ACTIONS[0],
            confidence=0.0,
            requires_human=False,
            independent_families=0,
        )

    if "ransomware" in families:
        reasons.append("comportement ransomware (famille de preuve)")
        tier = 4
    elif "exfiltration" in proof and independent >= 2:
        reasons.append("exfiltration + famille independante")
        tier = 4
    elif "malware" in proof and independent >= 2:
        reasons.append("malware confirme + famille independante")
        tier = 3
    elif proof:
        reasons.append(f"famille de preuve seule : {', '.join(proof)}")
        tier = 2
    elif independent >= 2:
        reasons.append("deux familles souples, aucune preuve : observation seule")
        tier = 1
    else:
        reasons.append(f"une seule famille souple : {families[0]}")
        tier = 0

    if tier == 4 and not hard_mode:
        reasons.append("coupure WAN exige une validation humaine (hors hard_mode)")

    confidence = min(1.0, score / 3.0)
    return Verdict(
        tier=tier,
        tier_name=TIER_NAMES[tier],
        reasons=tuple(reasons),
        families=families,
        proof_families=proof,
        actions=TIER_ACTIONS[tier],
        confidence=round(confidence, 3),
        requires_human=(tier == 4 and not hard_mode),
        independent_families=independent,
    )


class DefenseState:
    """Etat persistant : tier courant, historique, budget d'actions, ledger TTL."""

    def __init__(self, path: Path | None = None, *, quiet_seconds: int | None = None) -> None:
        self.path = Path(path) if path else Path(config.STATE_FILE)
        self.quiet_seconds = quiet_seconds if quiet_seconds is not None else config.QUIET_SECONDS
        self.tier = 0
        self.last_signal_ts = 0.0
        self.last_verdict: dict = {}
        self.action_history: list[float] = []
        self.ledger: dict[str, float] = {}

    def load(self) -> "DefenseState":
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return self
        self.tier = int(data.get("tier", 0))
        self.last_signal_ts = float(data.get("last_signal_ts", 0.0))
        self.last_verdict = dict(data.get("last_verdict") or {})
        self.action_history = [float(x) for x in data.get("action_history", [])]
        self.ledger = {str(k): float(v) for k, v in (data.get("ledger") or {}).items()}
        return self

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "tier": self.tier,
            "tier_name": TIER_NAMES.get(self.tier, "?"),
            "last_signal_ts": self.last_signal_ts,
            "last_verdict": self.last_verdict,
            "action_history": self.action_history[-50:],
            "ledger": self.ledger,
            "ts": time.time(),
        }
        self.path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    def register_action(self, now: float | None = None) -> None:
        now = now if now is not None else time.time()
        self.action_history.append(now)
        cutoff = now - config.ACTION_WINDOW_SECONDS
        self.action_history = [t for t in self.action_history if t >= cutoff]

    def action_budget_exhausted(self, now: float | None = None) -> bool:
        now = now if now is not None else time.time()
        cutoff = now - config.ACTION_WINDOW_SECONDS
        recent = [t for t in self.action_history if t >= cutoff]
        return len(recent) >= config.MAX_AUTO_ACTIONS

    def apply_tier(self, proposed: int, now: float | None = None) -> int:
        """Hysterese : on ne redescend qu'apres une periode de calme."""

        now = now if now is not None else time.time()
        if proposed > self.tier:
            self.tier = proposed
            self.last_signal_ts = now
            return self.tier
        if proposed < self.tier:
            if now - self.last_signal_ts >= self.quiet_seconds:
                self.tier = proposed
            else:
                return self.tier
        if proposed == self.tier and proposed > 0:
            self.last_signal_ts = now
        return self.tier

    def note_signal(self, now: float | None = None) -> None:
        self.last_signal_ts = now if now is not None else time.time()

    def expired_ledger(self, now: float | None = None) -> list[str]:
        now = now if now is not None else time.time()
        return [key for key, expiry in self.ledger.items() if expiry <= now]

    def set_ledger(self, key: str, ttl_seconds: int, now: float | None = None) -> None:
        now = now if now is not None else time.time()
        self.ledger[key] = now + ttl_seconds
