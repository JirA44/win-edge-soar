"""Export de features anonymisees (RGPD) a partir de logs d'acces ou de JA4.

Aucune adresse IP, URL ou contenu n'est conserve : seules les metriques
mathematiques utiles au moteur (intervalles inter-arrivee, volumes, ratios,
empreinte JA4) sont exportees, sous forme d'enregistrements JSON lines puis
d'un `.npz` pret a calibrer `swarm_defense`.

L'identifiant de session est un hash SHA-256 du couple (IP, salt ephemere) :
le salt vit en memoire et n'est jamais ecrit sur disque, donc le hash n'est pas
reversible a partir du fichier exporte.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path


@dataclass
class AnonymizedSession:
    session_hash: str
    cohort_hash: str
    request_count: int
    inter_arrival_ms: list[int] = field(default_factory=list)
    status_counts: dict[str, int] = field(default_factory=dict)
    bytes_total: int = 0
    assets_ratio: float = 0.0
    error_rate: float = 0.0
    missing_accept_language_rate: float = 0.0
    missing_cookie_rate: float = 0.0
    ja4: list[str] = field(default_factory=list)
    ts: float = field(default_factory=time.time)


class EphemeralAnonymizer:
    def __init__(self) -> None:
        self.salt = secrets.token_bytes(32)

    def hash_ip(self, ip: str, prefix: str = "session") -> str:
        digest = hashlib.sha256(self.salt + prefix.encode("utf-8") + ip.encode("utf-8")).hexdigest()
        return digest[:16]


def _intervals(timestamps: list[float]) -> list[int]:
    intervals: list[int] = []
    for previous, current in zip(timestamps, timestamps[1:]):
        intervals.append(int(round((current - previous) * 1000)))
    return intervals


def sessions_from_access_log(
    path: Path,
    *,
    session_seconds: float = 1800.0,
    anonymizer: EphemeralAnonymizer | None = None,
) -> list[AnonymizedSession]:
    import re

    anonymizer = anonymizer or EphemeralAnonymizer()
    combined = re.compile(
        r"^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+"
        r'"(?P<method>[A-Z]+)\s+(?P<path>[^"]+)"\s+(?P<status>\d{3})\s+(?P<bytes>\S+)'
        r'\s+"(?P<ref>[^"]*)"\s+"(?P<agent>[^"]*)"'
    )
    import datetime as dt

    grouped: dict[str, dict] = {}
    try:
        handle = path.open("r", encoding="utf-8", errors="replace")
    except OSError:
        return []

    with handle:
        for line in handle:
            match = combined.match(line.strip())
            if not match:
                continue
            ip = match.group("ip")
            try:
                timestamp = dt.datetime.strptime(match.group("time"), "%d/%b/%Y:%H:%M:%S %z").timestamp()
            except ValueError:
                continue
            try:
                size = 0 if match.group("bytes") == "-" else int(match.group("bytes"))
            except ValueError:
                size = 0
            status = match.group("status")
            request_path = match.group("path")
            agent = match.group("agent").lower()
            bucket = grouped.setdefault(
                ip,
                {"timestamps": [], "status": {}, "bytes": 0, "assets": 0, "errors": 0, "no_lang": 0, "no_cookie": 0},
            )
            bucket["timestamps"].append(timestamp)
            bucket["status"][status] = bucket["status"].get(status, 0) + 1
            bucket["bytes"] += size
            bucket["assets"] += 1 if any(token in request_path for token in (".css", ".js", ".png", ".jpg")) else 0
            bucket["errors"] += 1 if status != "200" else 0
            bucket["no_lang"] += 0 if "accept-language" in agent else 1
            bucket["no_cookie"] += 0 if "cookie" in agent else 1

    sessions: list[AnonymizedSession] = []
    for ip, bucket in grouped.items():
        timestamps = sorted(bucket["timestamps"])
        count = len(timestamps)
        if count == 0:
            continue
        sessions.append(
            AnonymizedSession(
                session_hash=anonymizer.hash_ip(ip, "session"),
                cohort_hash=anonymizer.hash_ip(ip, "cohort"),
                request_count=count,
                inter_arrival_ms=_intervals(timestamps),
                status_counts=bucket["status"],
                bytes_total=bucket["bytes"],
                assets_ratio=round(bucket["assets"] / count, 4),
                error_rate=round(bucket["errors"] / count, 4),
                missing_accept_language_rate=round(bucket["no_lang"] / count, 4),
                missing_cookie_rate=round(bucket["no_cookie"] / count, 4),
            )
        )
    return sessions


def export_jsonl(sessions: list[AnonymizedSession], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for session in sessions:
            handle.write(json.dumps(asdict(session), ensure_ascii=False) + "\n")
    return path


def export_npz(sessions: list[AnonymizedSession], path: Path) -> Path:
    import numpy as np

    path.parent.mkdir(parents=True, exist_ok=True)
    counts = np.array([max(0, session.request_count - 1) for session in sessions], dtype=np.int64)
    offsets = np.zeros(len(sessions) + 1, dtype=np.int64)
    np.cumsum(counts, out=offsets[1:])
    inter_arrival = np.zeros(int(offsets[-1]), dtype=np.float64)
    for index, session in enumerate(sessions):
        values = session.inter_arrival_ms[: counts[index]]
        inter_arrival[offsets[index] : offsets[index] + values.size] = values
    np.savez_compressed(
        path,
        inter_arrival_ms=inter_arrival,
        request_offsets=offsets,
        request_count=np.array([session.request_count for session in sessions], dtype=np.int64),
        error_rate=np.array([session.error_rate for session in sessions], dtype=np.float64),
        assets_ratio=np.array([session.assets_ratio for session in sessions], dtype=np.float64),
        missing_accept_language_rate=np.array(
            [session.missing_accept_language_rate for session in sessions], dtype=np.float64
        ),
        missing_cookie_rate=np.array([session.missing_cookie_rate for session in sessions], dtype=np.float64),
        bytes_total=np.array([session.bytes_total for session in sessions], dtype=np.float64),
        session_hash=np.array([session.session_hash for session in sessions]),
        cohort_hash=np.array([session.cohort_hash for session in sessions]),
    )
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export de features anonymisees (RGPD)")
    parser.add_argument("log", help="chemin du log d'acces (nginx/caddy combine)")
    parser.add_argument("--out-dir", default=".")
    parser.add_argument("--stem", default="anonymized")
    args = parser.parse_args(argv)

    out_dir = Path(args.out_dir)
    sessions = sessions_from_access_log(Path(args.log))
    jsonl_path = export_jsonl(sessions, out_dir / f"{args.stem}.jsonl")
    npz_path = export_npz(sessions, out_dir / f"{args.stem}.npz")
    print(f"{len(sessions)} session(s) anonymisee(s) -> {jsonl_path} | {npz_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
