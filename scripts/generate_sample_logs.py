#!/usr/bin/env python3
"""Generate a realistic sample Linux authentication log for demos and tests.

The output uses ISO-8601 timestamps with an explicit UTC offset so it can be
imported safely on any day of the year (real /var/log/auth.log files normally
use syslog timestamps without a year).

Usage:
    python scripts/generate_sample_logs.py
    python scripts/generate_sample_logs.py --output samples/sample_auth.log
"""
from __future__ import annotations

import argparse
import random
from datetime import datetime, timedelta
from pathlib import Path

HOSTS = ["demo-web01", "demo-db01", "demo-bastion"]
OFFICE_IPS = ["10.20.30.11", "10.20.30.12", "10.20.30.21", "10.20.30.22"]
USERS = ["alice", "bob", "carol", "dave", "erin"]


def iso(moment: datetime) -> str:
    return moment.astimezone().isoformat(timespec="seconds")


def sshd(host: str, message: str, pid: int = 4242) -> str:
    return f"sshd[{pid}]: {message}"


def build_lines(now: datetime, rng: random.Random) -> list[str]:
    rows: list[tuple[datetime, str]] = []

    def add(moment: datetime, host: str, message: str, pid: int = 4242) -> None:
        rows.append((moment, f"{iso(moment)} {host} {sshd(host, message, pid)}"))

    # Two days of ordinary business activity and the occasional typo.
    for day in range(2, 0, -1):
        day_base = (now - timedelta(days=day)).replace(
            hour=9, minute=0, second=0, microsecond=0
        )
        for hour in range(0, 9):
            for user in USERS:
                if rng.random() < 0.55:
                    moment = day_base + timedelta(
                        hours=hour, minutes=rng.randint(0, 59), seconds=rng.randint(0, 59)
                    )
                    ip = rng.choice(OFFICE_IPS)
                    host = rng.choice(HOSTS)
                    add(
                        moment,
                        host,
                        f"Accepted publickey for {user} from {ip} port "
                        f"{rng.randint(30000, 65000)} ssh2: RSA SHA256:demo",
                    )
                    add(
                        moment + timedelta(seconds=2),
                        host,
                        f"pam_unix(sshd:session): session opened for user {user}",
                    )
                if rng.random() < 0.12:
                    moment = day_base + timedelta(
                        hours=hour, minutes=rng.randint(0, 59), seconds=rng.randint(0, 59)
                    )
                    ip = rng.choice(OFFICE_IPS)
                    host = rng.choice(HOSTS)
                    add(
                        moment,
                        host,
                        f"Failed password for {user} from {ip} port "
                        f"{rng.randint(30000, 65000)} ssh2",
                    )

    # Brute force against admin from a single hostile address.
    brute_start = now - timedelta(minutes=5)
    for index in range(12):
        add(
            brute_start + timedelta(seconds=index * 18),
            "demo-bastion",
            f"Failed password for admin from 198.51.100.23 port "
            f"{41000 + index} ssh2",
            pid=5150,
        )

    # Password spraying: one attempt against many usernames.
    spray_start = now - timedelta(minutes=9)
    for index, user in enumerate(["alice", "bob", "carol", "dave", "erin", "frank"]):
        add(
            spray_start + timedelta(seconds=index * 45),
            "demo-web01",
            f"Failed password for invalid user {user} from 198.51.100.77 port "
            f"{52000 + index} ssh2",
            pid=5151,
        )

    # Success immediately after repeated failures (possible takeover).
    takeover_start = now - timedelta(minutes=7)
    for index in range(6):
        add(
            takeover_start + timedelta(seconds=index * 30),
            "demo-db01",
            f"Failed password for srv-admin from 203.0.113.55 port "
            f"{60000 + index} ssh2",
            pid=5152,
        )
    add(
        now - timedelta(minutes=2),
        "demo-db01",
        "Accepted password for srv-admin from 203.0.113.55 port 60123 ssh2",
        pid=5152,
    )
    add(
        now - timedelta(minutes=2) + timedelta(seconds=1),
        "demo-db01",
        "pam_unix(sshd:session): session opened for user srv-admin",
        pid=5152,
    )

    # Key-based attempt and a disconnected invalid user (parser coverage).
    add(
        now - timedelta(minutes=14),
        "demo-web01",
        "Failed publickey for deploy from 198.51.100.23 port 40022 ssh2",
        pid=5153,
    )
    add(
        now - timedelta(minutes=13),
        "demo-web01",
        "Invalid user oracle from 198.51.100.23 port 40023",
        pid=5154,
    )
    add(
        now - timedelta(minutes=12),
        "demo-web01",
        "Disconnected from invalid user oracle 198.51.100.23 port 40023",
        pid=5154,
    )

    rows.sort(key=lambda item: item[0])
    return [line for _, line in rows]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        default=str(Path(__file__).resolve().parent.parent / "samples" / "sample_auth.log"),
        help="Destination path (default: samples/sample_auth.log).",
    )
    args = parser.parse_args()

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    lines = build_lines(datetime.now().astimezone(), random.Random(20240517))
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {len(lines)} lines to {output}")
    print("Import with: python manage.py import_auth_log samples/sample_auth.log")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
