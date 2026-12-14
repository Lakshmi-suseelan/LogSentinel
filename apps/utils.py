"""Small shared helpers used across apps."""
from __future__ import annotations

import hashlib
import ipaddress
from typing import Iterable

from django.utils import timezone


def get_client_ip(request) -> str | None:
    """Return the best-effort client IP.

    X-Forwarded-For is only honoured when the app is deployed behind a trusted
    reverse proxy. For local development the REMOTE_ADDR is used.
    """
    if request is None:
        return None
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "")
    if forwarded:
        candidate = forwarded.split(",")[0].strip()
        if is_valid_ip(candidate):
            return candidate
    remote = request.META.get("REMOTE_ADDR", "")
    return remote if is_valid_ip(remote) else None


def is_valid_ip(value: str | None) -> bool:
    if not value:
        return False
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def normalize_ip(value: str | None) -> str | None:
    if not is_valid_ip(value):
        return None
    return str(ipaddress.ip_address(value.strip()))


def is_public_ip(value: str | None) -> bool:
    try:
        ip = ipaddress.ip_address((value or "").strip())
    except ValueError:
        return False
    return ip.is_global and not (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    )


def hash_terms(*parts: object, length: int = 64) -> str:
    raw = "|".join("" if part is None else str(part) for part in parts)
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:length]


def parse_iso_datetime(value: str):
    """Parse an ISO-8601 timestamp and make it timezone aware."""
    from datetime import datetime

    value = (value or "").strip()
    if not value:
        return None
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    for candidate in (value, value.replace(" ", "T")):
        try:
            dt = datetime.fromisoformat(candidate)
            if timezone.is_naive(dt):
                dt = timezone.make_aware(dt, timezone.get_current_timezone())
            return dt
        except ValueError:
            continue
    return None


def quiet_join(values: Iterable[str], sep: str = ", ") -> str:
    return sep.join(v for v in values if v)
