"""Filtre anti-faux-positif NAT base sur la diversite des empreintes TLS (JA4).

Un NAT legitime (entreprise, campus, 4G) agrege plusieurs navigateurs et
systemes d'exploitation : la diversite des empreintes JA4 derriere une meme IP
est elevee. Un essaim de bots derriere un proxy partage le meme script : la
diversite est quasi nulle. Ce module exploite cette difference pour
atténuer le verdict d'une IP dont le comportement resemble a celui d'un NAT.

La regle reste prudente : l'atténuation ne descend jamais la decision sous le
niveau T1 (observation) et ne s'applique qu'au-dessus d'un nombre minimal de
sessions observees.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict


class NatReputationGuard:
    def __init__(self, min_sessions_for_nat: int = 5, entropy_threshold: float = 1.2, window: int = 100):
        self.ip_ja4_history: dict[str, list[str]] = defaultdict(list)
        self.min_sessions = min_sessions_for_nat
        self.entropy_threshold = entropy_threshold
        self.window = window

    def record_handshake(self, ip: str, ja4_fingerprint: str) -> None:
        if not ip or not ja4_fingerprint:
            return
        history = self.ip_ja4_history[ip]
        history.append(ja4_fingerprint)
        if len(history) > self.window:
            del history[: len(history) - self.window]

    @staticmethod
    def shannon_entropy(items: list[str]) -> float:
        total = len(items)
        if total <= 1:
            return 0.0
        counts = Counter(items)
        return -sum((count / total) * math.log2(count / total) for count in counts.values())

    def entropy(self, ip: str) -> float:
        return self.shannon_entropy(self.ip_ja4_history.get(ip, []))

    def looks_like_nat(self, ip: str) -> bool:
        history = self.ip_ja4_history.get(ip, [])
        if len(history) < self.min_sessions:
            return False
        return self.entropy(ip) >= self.entropy_threshold

    def adjust_tier_for_nat(self, ip: str, proposed_tier: int) -> int:
        """Atténue le verdict si l'IP presente la signature d'un NAT legitime."""

        if proposed_tier <= 1:
            return proposed_tier
        if self.looks_like_nat(ip):
            return 1
        return proposed_tier

    def snapshot(self) -> dict:
        return {
            ip: {
                "sessions": len(history),
                "entropy": round(self.entropy(ip), 3),
                "nat_like": self.looks_like_nat(ip),
            }
            for ip, history in self.ip_ja4_history.items()
        }
