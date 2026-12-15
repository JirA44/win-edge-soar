"""Auto-escalade temporelle du niveau de confinement (L1 -> L4).

Plusieurs alertes isolees dans une fenetre glissante signalent une attaque
coordonnee ou une compromission en chaine : le niveau de confinement est alors
promu automatiquement, sans attente humaine.

Regles par defaut (fenetre de 10 s) :
- 25 alertes reseau L1 distinctes  -> L3 (confinement de segment) ;
- 3 alertes processus L2 distinctes -> L3 ;
- 5 alertes processus L2 distinctes -> L4 (kill-switch total).

Le moteur ne declenche jamais d'action lui-meme : il renvoie un niveau, la
decision et l'execution restent dans le pont SOAR.
"""

from __future__ import annotations

import time
from collections import deque


class AutoEscalationEngine:
    def __init__(
        self,
        window_seconds: float = 10.0,
        *,
        l1_threshold: int = 25,
        l2_to_l3: int = 3,
        l2_to_l4: int = 5,
    ) -> None:
        self.window_seconds = window_seconds
        self.l1_threshold = l1_threshold
        self.l2_to_l3 = l2_to_l3
        self.l2_to_l4 = l2_to_l4
        self.l1_events: deque[tuple[float, str]] = deque()
        self.l2_events: deque[tuple[float, str]] = deque()
        self.current_max_level = 0

    def _prune(self, queue: deque[tuple[float, str]], now: float) -> None:
        while queue and (now - queue[0][0]) > self.window_seconds:
            queue.popleft()

    def evaluate_level(self, base_level: int, *, key: str = "") -> int:
        """Renvoie le niveau effectif apres application des regles d'escalade."""

        now = time.time()
        self._prune(self.l1_events, now)
        self._prune(self.l2_events, now)
        final_level = int(base_level)

        if base_level == 1:
            if key and any(item[1] == key for item in self.l1_events):
                return final_level
            self.l1_events.append((now, key))
            distinct = len({item[1] for item in self.l1_events})
            if distinct >= self.l1_threshold:
                final_level = max(final_level, 3)
        elif base_level == 2:
            if key and any(item[1] == key for item in self.l2_events):
                return final_level
            self.l2_events.append((now, key))
            distinct = len({item[1] for item in self.l2_events})
            if distinct >= self.l2_to_l4:
                final_level = max(final_level, 4)
            elif distinct >= self.l2_to_l3:
                final_level = max(final_level, 3)

        self.current_max_level = max(self.current_max_level, final_level)
        return final_level

    def snapshot(self) -> dict:
        now = time.time()
        self._prune(self.l1_events, now)
        self._prune(self.l2_events, now)
        return {
            "window_seconds": self.window_seconds,
            "l1_distinct": len({item[1] for item in self.l1_events}),
            "l2_distinct": len({item[1] for item in self.l2_events}),
            "current_max_level": self.current_max_level,
        }
