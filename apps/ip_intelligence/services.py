"""IP validation, enrichment (free ip-api.com) and watch/block helpers."""
from __future__ import annotations

import ipaddress
import json
import logging
import urllib.error
import urllib.request
from datetime import timedelta

from django.core.cache import cache
from django.utils import timezone

from apps.utils import is_public_ip, normalize_ip
from apps.settings_manager.services import get_security_settings

from .models import IPBlocklist, IPIntelligence, IPWatchlist

logger = logging.getLogger(__name__)

LOOKUP_TTL = timedelta(days=7)
WATCH_CACHE_SECONDS = 30


def is_private_or_reserved(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return not address.is_global


def _record_private(ip: str) -> IPIntelligence:
    obj, _ = IPIntelligence.objects.update_or_create(
        ip=ip,
        defaults={
            "is_public": False,
            "success": False,
            "source": "local",
            "note": (
                "Private, loopback or reserved address. External geolocation was not "
                "requested for privacy reasons."
            ),
            "looked_up_at": timezone.now(),
            "country": "",
            "city": "",
            "isp": "",
            "org": "",
        },
    )
    return obj


def lookup_ip(ip: str, force: bool = False) -> IPIntelligence:
    normalized = normalize_ip(ip)
    if not normalized:
        raise ValueError("Invalid IP address")

    existing = IPIntelligence.objects.filter(ip=normalized).first()
    if not is_public_ip(normalized):
        return _record_private(normalized)

    if (
        existing
        and existing.success
        and existing.source != "simulated"
        and not force
        and existing.looked_up_at
        and timezone.now() - existing.looked_up_at < LOOKUP_TTL
    ):
        return existing

    cfg = get_security_settings()
    if not cfg.geo_lookup_enabled:
        obj, _ = IPIntelligence.objects.update_or_create(
            ip=normalized,
            defaults={
                "is_public": True,
                "success": False,
                "source": "local",
                "note": "GeoIP lookups are disabled in Security Settings.",
                "looked_up_at": timezone.now(),
            },
        )
        return obj

    url = (
        f"http://ip-api.com/json/{normalized}"
        "?fields=status,message,country,countryCode,regionName,city,isp,org,as,lat,lon,query"
    )
    try:
        request = urllib.request.Request(
            url, headers={"User-Agent": "SentinelSOC/1.0 (login-monitoring-project)"}
        )
        with urllib.request.urlopen(request, timeout=4) as response:
            payload = json.loads(response.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        logger.warning("GeoIP lookup failed for %s: %s", normalized, exc)
        obj, _ = IPIntelligence.objects.update_or_create(
            ip=normalized,
            defaults={
                "is_public": True,
                "success": False,
                "source": "ip-api",
                "note": "Lookup failed or the free service was unreachable.",
                "looked_up_at": timezone.now(),
            },
        )
        return obj

    if payload.get("status") != "success":
        obj, _ = IPIntelligence.objects.update_or_create(
            ip=normalized,
            defaults={
                "is_public": True,
                "success": False,
                "source": "ip-api",
                "note": (payload.get("message") or "Lookup did not return a result.")[:300],
                "looked_up_at": timezone.now(),
            },
        )
        return obj

    lat = payload.get("lat")
    lon = payload.get("lon")
    obj, _ = IPIntelligence.objects.update_or_create(
        ip=normalized,
        defaults={
            "is_public": True,
            "country": payload.get("country") or "",
            "country_code": payload.get("countryCode") or "",
            "region": payload.get("regionName") or "",
            "city": payload.get("city") or "",
            "isp": payload.get("isp") or "",
            "org": payload.get("org") or "",
            "asn": payload.get("as") or "",
            "latitude": lat if isinstance(lat, (int, float)) else None,
            "longitude": lon if isinstance(lon, (int, float)) else None,
            "source": "ip-api",
            "success": True,
            "note": "Approximate location based on the public IP address.",
            "looked_up_at": timezone.now(),
        },
    )
    return obj


def is_ip_watched(ip: str | None) -> bool:
    if not ip:
        return False
    key = f"ipwatch:{ip}"
    cached = cache.get(key)
    if cached is not None:
        return cached
    entry = IPWatchlist.objects.filter(ip=ip, is_active=True).first()
    result = bool(entry and not entry.is_expired)
    cache.set(key, result, WATCH_CACHE_SECONDS)
    return result


def is_ip_blocked(ip: str | None) -> bool:
    if not ip:
        return False
    key = f"ipblock:{ip}"
    cached = cache.get(key)
    if cached is not None:
        return cached
    entry = IPBlocklist.objects.filter(ip=ip, is_active=True).first()
    result = bool(entry and not entry.is_expired)
    cache.set(key, result, WATCH_CACHE_SECONDS)
    return result


def clear_ip_cache(ip: str) -> None:
    cache.delete(f"ipwatch:{ip}")
    cache.delete(f"ipblock:{ip}")
