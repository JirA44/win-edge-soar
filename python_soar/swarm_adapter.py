"""Adaptateur : telemetrie reelle -> moteur `swarm_defense` -> verdicts.

Le moteur de reference travaille sur des tableaux numpy (TrafficDataset).
On construit donc un TrafficDataset a partir de sessions reelles (logs d'acces
reverse-proxy ou telemetry du sniffer Rust), puis on appelle
`extract_features` / `ResponseEngine.decide`.

Limite assumee et documentee : les seuils sont calibres sur le trafic
simulateur (seed 20261203), pas sur le trafic reel du poste. Un calibrage
shadow sur trafic reel est requis avant tout usage en mode enforce.
"""

from __future__ import annotations

import pickle
import time
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from . import config


@dataclass
class Session:
    """Une session reseau observee."""

    ip: str
    requests: list[dict]
    start: float = 0.0
    cohort: int = -1

    @property
    def n_requests(self) -> int:
        return len(self.requests)


def build_dataset(sessions: list[Session]):
    """Construit un `swarm_defense.traffic.TrafficDataset` depuis des sessions."""

    from swarm_defense.traffic import TrafficDataset

    n_sessions = len(sessions)
    counts = np.array([max(1, s.n_requests) for s in sessions], dtype=np.int64)
    offsets = np.zeros(n_sessions + 1, dtype=np.int64)
    np.cumsum(counts, out=offsets[1:])

    total = int(offsets[-1])
    request_session = np.zeros(total, dtype=np.int64)
    request_time = np.zeros(total, dtype=np.float64)
    request_dt = np.zeros(total, dtype=np.float64)
    request_asset = np.zeros(total, dtype=np.float64)
    request_status = np.full(total, 200, dtype=np.int64)
    request_bytes = np.zeros(total, dtype=np.float64)
    request_accept_language = np.ones(total, dtype=bool)
    request_cookie = np.ones(total, dtype=bool)
    request_page = np.zeros(total, dtype=np.int64)

    cursor = 0
    for index, session in enumerate(sessions):
        previous = None
        for request in session.requests:
            request_session[cursor] = index
            timestamp = float(request.get("t", session.start + cursor))
            request_time[cursor] = timestamp
            if previous is not None:
                request_dt[cursor] = max(0.0, timestamp - previous)
            previous = timestamp
            request_asset[cursor] = 1.0 if request.get("asset") else 0.0
            request_status[cursor] = int(request.get("status", 200))
            request_bytes[cursor] = float(request.get("bytes", 0))
            request_accept_language[cursor] = bool(request.get("accept_language", True))
            request_cookie[cursor] = bool(request.get("cookie", True))
            request_page[cursor] = int(request.get("page", 0))
            cursor += 1

    return TrafficDataset(
        session_start=np.array([s.start for s in sessions], dtype=np.float64),
        session_label=np.zeros(n_sessions, dtype=np.int64),
        session_subtype=np.zeros(n_sessions, dtype=np.int64),
        session_cohort=np.array([s.cohort for s in sessions], dtype=np.int64),
        session_requests=counts,
        request_offsets=offsets,
        request_session=request_session,
        request_time=request_time,
        request_dt=request_dt,
        request_asset=request_asset,
        request_status=request_status,
        request_bytes=request_bytes,
        request_accept_language=request_accept_language,
        request_cookie=request_cookie,
        request_page=request_page,
    )


def make_engine(cache_path: Path | None = None, *, seed: int = 20261203, n_sessions: int = 6000):
    """Construit (et met en cache) un moteur calibre sur trafic humain simule."""

    from swarm_defense import DetectionConfig, ResponseEngine, TierConfig, extract_features, generate_traffic, make_splits
    from swarm_defense.traffic import TrafficConfig

    cache_path = cache_path or (config.STATE_DIR / "swarm_engine.pkl")
    if cache_path.exists():
        try:
            with cache_path.open("rb") as handle:
                payload = pickle.load(handle)
            if payload.get("seed") == seed:
                return payload["engine"]
        except (OSError, pickle.UnpicklingError, EOFError, KeyError):
            pass

    detection = DetectionConfig()
    dataset = generate_traffic(TrafficConfig(), n_sessions, seed=seed)
    splits = make_splits(dataset, detection, seed=seed)
    table = extract_features(dataset, detection)
    engine = ResponseEngine(detection, TierConfig())
    engine.fit(table, splits == 0)
    scores = engine.score(table)
    engine.calibrate(scores, splits == 1)

    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        with cache_path.open("wb") as handle:
            pickle.dump({"seed": seed, "engine": engine}, handle)
    except OSError:
        pass
    return engine


def evaluate_sessions(sessions: list[Session], engine=None) -> list[dict]:
    """Evalue des sessions reelles et renvoie un verdict par session."""

    if not sessions:
        return []
    engine = engine or make_engine()
    from swarm_defense import extract_features
    from swarm_defense.config import DetectionConfig

    dataset = build_dataset(sessions)
    table = extract_features(dataset, DetectionConfig())
    scores = engine.score(table)
    decision = engine.decide(scores, table)

    results: list[dict] = []
    tiers = list(decision.tier)
    for index, session in enumerate(sessions):
        tier = int(tiers[index]) if index < len(tiers) else 0
        results.append(
            {
                "ip": session.ip,
                "tier": tier,
                "requests": session.n_requests,
                "threat_score": float(getattr(decision, "threat_score", 0.0)),
                "reason": str(getattr(decision, "t3_reason", "") or ""),
                "graph_decisive": bool(getattr(decision, "graph_decisive", False)),
                "ts": time.time(),
            }
        )
    return results


def sessions_from_access_log(path: Path, *, session_seconds: float = 1800.0) -> list[Session]:
    """Lit un log d'acces et reconstruit des sessions.

    Formats acceptes :
    - JSON lines : `{"ip": ..., "ts": ..., "status": ..., "bytes": ..., "path": ...}`
    - format combine (nginx/Apache/Caddy) :
      `ip - - [15/Dec/2026:01:00:00 +0100] "GET /a HTTP/1.1" 200 512 "-" "UA"`
    - format epoch simple : `ip ... <epoch> ... <status> <bytes> ...`
    """

    import datetime as _dt
    import re

    combined = re.compile(
        r"^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+"
        r'"(?P<method>[A-Z]+)\s+(?P<path>[^"]+)"\s+(?P<status>\d{3})\s+(?P<bytes>\S+)'
        r'\s+"(?P<ref>[^"]*)"\s+"(?P<agent>[^"]*)"'
    )

    sessions: dict[str, Session] = {}
    try:
        handle = path.open("r", encoding="utf-8", errors="replace")
    except OSError:
        return []

    with handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            ip = None
            timestamp = None
            status = 200
            size = 0.0
            request_path = ""
            agent = ""
            referer = ""

            if line.startswith("{"):
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError:
                    continue
                ip = payload.get("ip") or payload.get("remote_addr") or payload.get("client_ip")
                timestamp = payload.get("ts") or payload.get("timestamp") or payload.get("time")
                status = int(payload.get("status", 200) or 200)
                size = float(payload.get("bytes", payload.get("size", 0)) or 0)
                request_path = str(payload.get("path", payload.get("uri", "")))
                agent = str(payload.get("user_agent", payload.get("agent", "")))
                referer = str(payload.get("referer", ""))
            else:
                match = combined.match(line)
                if match:
                    ip = match.group("ip")
                    try:
                        timestamp = _dt.datetime.strptime(
                            match.group("time"), "%d/%b/%Y:%H:%M:%S %z"
                        ).timestamp()
                    except ValueError:
                        timestamp = None
                    status = int(match.group("status"))
                    raw_bytes = match.group("bytes")
                    size = 0.0 if raw_bytes == "-" else float(raw_bytes)
                    request_path = match.group("path")
                    agent = match.group("agent")
                    referer = match.group("ref")
                else:
                    parts = line.split()
                    if len(parts) < 7:
                        continue
                    ip = parts[0]
                    try:
                        timestamp = float(parts[3])
                    except ValueError:
                        continue
                    try:
                        status = int(parts[5])
                    except ValueError:
                        status = 200
                    try:
                        size = float(parts[6])
                    except ValueError:
                        size = 0.0
                    agent = parts[-1]

            if not ip or timestamp is None:
                continue

            session = sessions.get(ip)
            if session is None or timestamp - session.start > session_seconds:
                session = Session(ip=ip, requests=[], start=timestamp)
                sessions[ip] = session
            session.requests.append(
                {
                    "t": timestamp,
                    "status": status,
                    "bytes": size,
                    "asset": any(token in request_path for token in (".css", ".js", ".png", ".jpg", ".woff")),
                    "accept_language": "accept-language" in agent.lower(),
                    "cookie": "cookie" in agent.lower() or bool(referer),
                    "page": len(session.requests),
                }
            )
    return list(sessions.values())
