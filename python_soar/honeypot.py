"""Honeypot T3 : piege local qui retient les attaquants et collecte leurs payloads.

Le honeypot n'ecoute que sur 127.0.0.1 (ou l'adresse explicitement demandee) :
la redirection depuis l'exterieur se fait via `netsh interface portproxy`
cible sur une IP precise, jamais sur 0.0.0.0.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import time
from dataclasses import dataclass
from pathlib import Path

from . import config

EXPLOIT_SIGNATURES = (
    (re.compile(r"(?i)\bunion\s+(all\s+)?select\b"), "sqli_union_select"),
    (re.compile(r"(?i)(/etc/passwd|/proc/self/environ|win\.ini)"), "lfi_traversal"),
    (re.compile(r"(?i)<script[^>]*>"), "xss_script_tag"),
    (re.compile(r"(?i)\beval\s*\("), "code_eval"),
    (re.compile(r"(?i)(cmd\.exe|/bin/(ba)?sh|powershell)"), "command_shell"),
    (re.compile(r"(?i)(base64_decode|atob\(|powershell\s+-enc)"), "encoded_payload"),
    (re.compile(r"(?i)(etc/passwd|\.\./\.\./)"), "path_traversal"),
    (re.compile(r"(?i)(<%!|\bxp_cmdshell\b)"), "sqlserver_rce"),
    (re.compile(r"(?i)(aws_access_key_id|api[_-]?key\s*[=:])"), "credential_probe"),
)

CAPTURE_FILE = config.HONEYPOT_DIR / "captures.jsonl"
SIGNATURE_FILE = config.HONEYPOT_DIR / "signature_candidates.jsonl"


@dataclass
class Capture:
    ts: float
    source_ip: str
    port: int
    payload_preview: str
    bytes: int
    signatures: list[str]


def extract_signatures(payload: str) -> list[str]:
    found: list[str] = []
    for pattern, label in EXPLOIT_SIGNATURES:
        if pattern.search(payload):
            found.append(label)
    return found


def _append(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, ensure_ascii=False) + "\n")


async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, *, tarpit_seconds: float) -> None:
    peer = writer.get_extra_info("peername")
    source_ip = peer[0] if peer else "inconnu"
    local = writer.get_extra_info("sockname")
    port = local[1] if local else 0
    try:
        data = await asyncio.wait_for(reader.read(4096), timeout=5.0)
    except (asyncio.TimeoutError, OSError):
        data = b""
    payload = data.decode("utf-8", errors="replace")
    signatures = extract_signatures(payload)
    capture = Capture(
        ts=time.time(),
        source_ip=source_ip,
        port=port,
        payload_preview=payload[:1000],
        bytes=len(data),
        signatures=signatures,
    )
    _append(
        CAPTURE_FILE,
        {
            "ts": capture.ts,
            "source_ip": capture.source_ip,
            "port": capture.port,
            "bytes": capture.bytes,
            "payload_preview": capture.payload_preview,
            "signatures": capture.signatures,
        },
    )
    for label in capture.signatures:
        _append(SIGNATURE_FILE, {"ts": capture.ts, "signature": label, "source_ip": capture.source_ip})
    if tarpit_seconds > 0:
        await asyncio.sleep(tarpit_seconds)
    body = b"<html><body>System loading...</body></html>"
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/html\r\n"
        + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        + body
    )
    try:
        writer.write(response)
        await writer.drain()
    except OSError:
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except (OSError, asyncio.CancelledError):
            pass


async def serve(host: str = config.HONEYPOT_HOST, port: int = config.HONEYPOT_PORT, *, tarpit_seconds: float = 4.0):
    """Demarre le honeypot ; retourne le serveur asyncio."""

    server = await asyncio.start_server(
        lambda r, w: _handle(r, w, tarpit_seconds=tarpit_seconds),
        host,
        port,
    )
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Honeypot T3 local (tarpit + capture de payloads)")
    parser.add_argument("--host", default=config.HONEYPOT_HOST)
    parser.add_argument("--port", type=int, default=config.HONEYPOT_PORT)
    parser.add_argument("--tarpit", type=float, default=4.0, help="secondes de retention")
    args = parser.parse_args(argv)

    async def _run() -> None:
        server = await serve(args.host, args.port, tarpit_seconds=args.tarpit)
        sockets = ", ".join(str(sock.getsockname()) for sock in server.sockets or [])
        print(f"[honeypot] actif sur {sockets} - captures: {CAPTURE_FILE}")
        async with server:
            await server.serve_forever()

    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        print("[honeypot] arrete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
