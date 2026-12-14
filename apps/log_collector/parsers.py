"""Parsers for Linux authentication logs (/var/log/auth.log, journalctl).

The parser is deliberately defensive: unrecognized lines return ``None`` and are
counted as skipped rather than guessed at.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta

from django.utils import timezone

SYSLOG_WITH_HOST = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^:\[]+?)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
SYSLOG_NO_HOST = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<proc>[^:\[]+?)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
ISO_WITH_HOST = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?"
    r"(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<host>\S+)\s+"
    r"(?P<proc>[^:\[]+?)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
ISO_NO_HOST = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?"
    r"(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<proc>[^:\[]+?)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)

IP = r"(?P<ip>[0-9a-fA-F:.]+)"

FAILED_INVALID = re.compile(r"Failed password for invalid user (?P<user>\S+) from " + IP)
FAILED_USER = re.compile(r"Failed password for (?:illegal user )?(?P<user>\S+) from " + IP)
FAILED_PUBKEY = re.compile(
    r"Failed publickey for (?:invalid user )?(?P<user>\S+) from " + IP
)
ACCEPTED = re.compile(
    r"Accepted (?P<method>password|publickey|keyboard-interactive/pam|gssapi-with-mic) "
    r"for (?P<user>\S+) from " + IP
)
INVALID_USER = re.compile(r"Invalid user (?P<user>\S+) from " + IP)
PAM_ILLEGAL = re.compile(
    r"(?:illegal user|invalid user) (?P<user>\S+) from " + IP
)
SESSION_OPENED = re.compile(
    r"pam_unix\(sshd:session\): session opened for user (?P<user>\S+)"
)
SESSION_CLOSED = re.compile(
    r"pam_unix\(sshd:session\): session closed for user (?P<user>\S+)"
)
SESSION_CLOSED_SIMPLE = re.compile(r"session closed for user (?P<user>\S+)")
AUTH_FAILURE = re.compile(
    r"authentication failure;.*?(?:rhost=(?P<ip>\S+))?.*?(?:user=(?P<user>\S+))?"
)
DISCONNECTED_INVALID = re.compile(
    r"Disconnected from invalid user (?P<user>\S+) " + IP
)
ACCEPTED_NONE = re.compile(r"Accepted none for (?P<user>\S+) from " + IP)


def _parse_syslog_timestamp(value: str, default_year: int | None = None):
    now = timezone.localtime()
    year = default_year or now.year
    for fmt in ("%b %d %H:%M:%S",):
        try:
            dt = datetime.strptime(f"{value} {year}", f"{fmt} %Y")
        except ValueError:
            continue
        aware = timezone.make_aware(dt, timezone.get_current_timezone())
        # Handle December logs read in January, or future-dated lines.
        if aware > now + timedelta(days=2):
            aware = aware.replace(year=year - 1)
        return aware
    return None


def _parse_iso_timestamp(value: str):
    candidate = value.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if timezone.is_naive(dt):
        dt = timezone.make_aware(dt, timezone.get_current_timezone())
    return dt


def _extract_prefix(line: str):
    """Return (timestamp, hostname, message) or (None, '', line)."""
    for regex in (ISO_WITH_HOST, ISO_NO_HOST):
        match = regex.match(line)
        if match:
            ts = _parse_iso_timestamp(match.group("ts"))
            if ts:
                return ts, match.groupdict().get("host") or "", match.group("msg")
    for regex in (SYSLOG_WITH_HOST, SYSLOG_NO_HOST):
        match = regex.match(line)
        if match:
            ts = _parse_syslog_timestamp(match.group("ts"))
            if ts:
                return ts, match.groupdict().get("host") or "", match.group("msg")
    return None, "", line


def parse_auth_log_line(line: str):
    """Parse one auth.log / journalctl line into a normalized event dict."""
    raw = (line or "").rstrip("\r\n")
    if not raw.strip():
        return None
    timestamp, hostname, message = _extract_prefix(raw)
    if timestamp is None:
        return None

    base = {
        "timestamp": timestamp,
        "hostname": hostname,
        "raw_line": raw,
        "source_system": "linux",
        "username": "unknown",
        "ip_address": None,
        "status": "FAILURE",
        "event_type": "SSH_FAILURE",
        "auth_method": "password",
        "failure_reason": "",
    }

    match = FAILED_INVALID.search(message)
    if match:
        base.update(
            username=match.group("user"),
            ip_address=match.group("ip"),
            event_type="INVALID_USER",
            failure_reason="Invalid username in SSH password attempt",
        )
        return base

    match = FAILED_USER.search(message)
    if match:
        base.update(
            username=match.group("user"),
            ip_address=match.group("ip"),
            event_type="SSH_FAILURE",
            failure_reason="Failed SSH password authentication",
        )
        return base

    match = FAILED_PUBKEY.search(message)
    if match:
        base.update(
            username=match.group("user"),
            ip_address=match.group("ip"),
            event_type="SSH_FAILURE",
            auth_method="publickey",
            failure_reason="Failed SSH public key authentication",
        )
        return base

    match = ACCEPTED.search(message)
    if match:
        base.update(
            status="SUCCESS",
            event_type="SSH_SUCCESS",
            username=match.group("user"),
            ip_address=match.group("ip"),
            auth_method=match.group("method"),
            failure_reason="",
        )
        return base

    match = ACCEPTED_NONE.search(message)
    if match:
        base.update(
            status="SUCCESS",
            event_type="SSH_SUCCESS",
            username=match.group("user"),
            ip_address=match.group("ip"),
            auth_method="none",
        )
        return base

    match = INVALID_USER.search(message)
    if match:
        base.update(
            username=match.group("user"),
            ip_address=match.group("ip"),
            event_type="INVALID_USER",
            failure_reason="Invalid username",
        )
        return base

    match = PAM_ILLEGAL.search(message)
    if match:
        base.update(
            username=match.group("user"),
            ip_address=match.group("ip"),
            event_type="INVALID_USER",
            failure_reason="Authentication attempted for an unknown user",
        )
        return base

    match = SESSION_OPENED.search(message)
    if match:
        base.update(
            status="SUCCESS",
            event_type="SESSION_OPENED",
            username=match.group("user"),
            auth_method="session",
        )
        return base

    match = SESSION_CLOSED.search(message) or SESSION_CLOSED_SIMPLE.search(message)
    if match:
        base.update(
            status="INFO",
            event_type="SESSION_CLOSED",
            username=match.group("user"),
            auth_method="session",
            failure_reason="",
        )
        return base

    match = DISCONNECTED_INVALID.search(message)
    if match:
        base.update(
            username=match.group("user"),
            ip_address=match.group("ip"),
            event_type="INVALID_USER",
            failure_reason="Disconnected invalid user",
        )
        return base

    if "authentication failure" in message.lower():
        match = AUTH_FAILURE.search(message)
        if match:
            base.update(
                username=(match.groupdict().get("user") or "unknown").strip(),
                ip_address=match.groupdict().get("ip"),
                event_type="SSH_FAILURE",
                failure_reason="PAM authentication failure",
            )
            return base

    return None


def parse_lines(lines, default_year: int | None = None):
    """Parse an iterable of lines, returning (events, skipped_count)."""
    events = []
    skipped = 0
    for line in lines:
        parsed = parse_auth_log_line(line)
        if parsed:
            if default_year and parsed["timestamp"].year == timezone.localtime().year:
                # Only override when the line has no explicit year (syslog format).
                if not re.match(r"^\d{4}-", line.strip()):
                    parsed["timestamp"] = parsed["timestamp"].replace(year=default_year)
            events.append(parsed)
        else:
            skipped += 1
    return events, skipped


def looks_like_auth_line(line: str) -> bool:
    return any(
        token in line
        for token in ("sshd", "Failed password", "Accepted ", "session opened", "Invalid user")
    )
