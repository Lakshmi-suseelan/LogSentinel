#!/usr/bin/env python3
"""Incremental Linux authentication-log collector for Sentinel SOC.

This helper is intended to run on the monitored Linux host (or a host that can
read the auth log). It keeps a small state file with the last read byte offset
and pushes new lines to the Django collector API using the shared ingest token.

Examples
--------
    export SECURITY_INGEST_TOKEN="change-me"
    python scripts/linux_collector.py --file /var/log/auth.log \
        --url http://soc.example.internal:8000/api/ingest/auth-events/ \
        --source-name linux-web01 --hostname web01

    # systemd journal instead of a file
    python scripts/linux_collector.py --journal --unit ssh \
        --url http://soc.example.internal:8000/api/ingest/auth-events/

    # continuous mode (or run from cron/systemd timer once per minute)
    python scripts/linux_collector.py --file /var/log/auth.log --interval 60
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

DEFAULT_STATE = Path.home() / ".sentinel-soc-collector.json"


def load_state(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def save_state(path: Path, state: dict) -> None:
    try:
        path.write_text(json.dumps(state, indent=2), encoding="utf-8")
    except OSError as exc:
        print(f"warning: could not save state file {path}: {exc}", file=sys.stderr)


def read_file_lines(path: Path, state: dict, max_lines: int) -> tuple[list[str], int]:
    """Read complete new lines. Detects truncation/log rotation."""
    offset = int(state.get("offset", 0))
    size = path.stat().st_size
    if size < offset:
        print("Log rotation detected; restarting from the beginning.", file=sys.stderr)
        offset = 0
    if size == offset:
        return [], offset
    with path.open("rb") as handle:
        handle.seek(offset)
        data = handle.read()
    consumed = 0
    lines: list[str] = []
    for raw in data.splitlines(keepends=True):
        if len(lines) >= max_lines:
            break
        if not raw.endswith(b"\n"):
            break
        lines.append(raw.decode("utf-8", errors="replace").rstrip("\r\n"))
        consumed += len(raw)
    return lines, offset + consumed


def read_journal_lines(state: dict, unit: str, max_lines: int) -> tuple[list[str], float]:
    """Read recent journal entries using an epoch cursor."""
    since = float(state.get("journal_epoch", time.time() - 300))
    command = [
        "journalctl",
        "--no-pager",
        "-o",
        "short-iso",
        "--since",
        f"@{since:.0f}",
        "-n",
        str(max_lines),
    ]
    if unit:
        command.extend(["-u", unit])
    completed = subprocess.run(
        command, capture_output=True, text=True, timeout=30, check=False
    )
    if completed.returncode != 0:
        raise RuntimeError(completed.stderr.strip() or "journalctl failed")
    lines = [line for line in completed.stdout.splitlines() if line.strip()]
    return lines, time.time()


def post_lines(url: str, token: str, source_name: str, hostname: str, lines: list[str], timeout: int):
    payload = json.dumps(
        {"source_name": source_name, "hostname": hostname, "lines": lines}
    ).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Ingest-Token": token,
            "User-Agent": "SentinelSOC-Collector/1.0",
        },
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8", errors="replace"))


def collect_once(args, state: dict) -> dict:
    if args.journal:
        lines, cursor = read_journal_lines(state, args.unit, args.batch_size)
        state["journal_epoch"] = cursor
    else:
        path = Path(args.file)
        if not path.exists():
            raise FileNotFoundError(f"Log file not found: {path}")
        lines, offset = read_file_lines(path, state, args.batch_size)
        state["offset"] = offset
        state["path"] = str(path)

    if not lines:
        return {"created": 0, "duplicates": 0, "unparsed_lines": 0, "lines": 0}
    if args.dry_run:
        for line in lines[:10]:
            print(line)
        print(f"... {len(lines)} line(s) would be sent.")
        return {"created": 0, "duplicates": 0, "unparsed_lines": 0, "lines": len(lines)}

    result = post_lines(
        args.url, args.token, args.source_name, args.hostname, lines, args.timeout
    )
    result["lines"] = len(lines)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--file", default="/var/log/auth.log", help="Auth log to follow.")
    source.add_argument("--journal", action="store_true", help="Read the systemd journal.")
    parser.add_argument("--unit", default="ssh", help="Journal unit for --journal (default: ssh).")
    parser.add_argument(
        "--url",
        default=os.getenv(
            "SENTINEL_URL", "http://127.0.0.1:8000/api/ingest/auth-events/"
        ),
        help="Collector API endpoint.",
    )
    parser.add_argument(
        "--token",
        default=os.getenv("SECURITY_INGEST_TOKEN", ""),
        help="Ingest token (or set SECURITY_INGEST_TOKEN).",
    )
    parser.add_argument(
        "--source-name",
        default=f"linux-{socket.gethostname()}",
        help="Display name for the log source in Sentinel SOC.",
    )
    parser.add_argument(
        "--hostname", default=socket.gethostname(), help="Hostname reported to the server."
    )
    parser.add_argument("--state-file", default=str(DEFAULT_STATE), help="Cursor/state file.")
    parser.add_argument("--batch-size", type=int, default=500, help="Maximum lines per POST.")
    parser.add_argument("--timeout", type=int, default=15, help="HTTP timeout in seconds.")
    parser.add_argument(
        "--interval",
        type=int,
        default=0,
        help="Run continuously, sleeping this many seconds between scans (0 = once).",
    )
    parser.add_argument("--dry-run", action="store_true", help="Print lines instead of sending.")
    args = parser.parse_args()

    if not args.token and not args.dry_run:
        print(
            "error: no ingest token. Set SECURITY_INGEST_TOKEN or pass --token.",
            file=sys.stderr,
        )
        return 2

    state_path = Path(args.state_file)
    state = load_state(state_path)
    while True:
        try:
            result = collect_once(args, state)
            save_state(state_path, state)
            print(
                f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] sent {result.get('lines', 0)} "
                f"line(s): {result.get('created', 0)} created, "
                f"{result.get('duplicates', 0)} duplicate, "
                f"{result.get('unparsed_lines', 0)} unparsed."
            )
        except FileNotFoundError as exc:
            print(f"error: {exc}", file=sys.stderr)
            if not args.interval:
                return 1
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            print(f"server rejected the batch ({exc.code}): {body}", file=sys.stderr)
            if not args.interval:
                return 1
        except (urllib.error.URLError, OSError, RuntimeError, ValueError) as exc:
            print(f"collection failed: {exc}", file=sys.stderr)
            if not args.interval:
                return 1
        if not args.interval:
            return 0
        time.sleep(max(1, args.interval))


if __name__ == "__main__":
    raise SystemExit(main())
