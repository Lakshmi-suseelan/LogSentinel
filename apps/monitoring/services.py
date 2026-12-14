"""Normalized event recording used by web auth signals and log importers."""
from __future__ import annotations

import logging
from typing import Any

from django.utils import timezone

from apps.utils import (
    get_client_ip,
    hash_terms,
    normalize_ip,
)

from .models import AuthStatus, EventType, LoginEvent

logger = logging.getLogger(__name__)

WEB_SOURCE_NAME = "Django Web Application"


def detect_operating_system(user_agent: str) -> str:
    ua = (user_agent or "").lower()
    if not ua:
        return ""
    if "android" in ua:
        return "Android"
    if "iphone" in ua or "ipad" in ua or "ios" in ua:
        return "iOS"
    if "windows" in ua:
        return "Windows"
    if "mac os" in ua or "macintosh" in ua:
        return "macOS"
    if "linux" in ua:
        return "Linux"
    if "curl" in ua or "python" in ua or "wget" in ua:
        return "Automation client"
    return "Unknown"


def get_web_log_source():
    from apps.log_collector.models import LogSource, SourceHealth, SourceType

    source, _ = LogSource.objects.get_or_create(
        name=WEB_SOURCE_NAME,
        defaults={
            "source_type": SourceType.WEB,
            "hostname": "localhost",
            "is_active": True,
            "health": SourceHealth.HEALTHY,
            "status_message": "Django authentication signal listener is active.",
        },
    )
    return source


def record_web_event(
    *,
    username: str,
    status: str,
    event_type: str,
    request=None,
    user=None,
    failure_reason: str = "",
    trigger_detection: bool = True,
):
    ua = request.META.get("HTTP_USER_AGENT", "") if request is not None else ""
    return record_auth_event(
        username=username or "unknown",
        status=status,
        event_type=event_type,
        ip_address=get_client_ip(request) if request is not None else None,
        timestamp=timezone.now(),
        auth_method="password" if "LOGIN" in event_type else "session",
        user_agent=ua,
        operating_system=detect_operating_system(ua),
        source_system="web",
        log_source=get_web_log_source(),
        failure_reason=failure_reason,
        user=user,
        trigger_detection=trigger_detection,
    )


def record_auth_event(
    *,
    username: str,
    status: str,
    event_type: str,
    ip_address: str | None = None,
    timestamp=None,
    auth_method: str = "password",
    user_agent: str = "",
    operating_system: str = "",
    source_system: str = "web",
    log_source=None,
    failure_reason: str = "",
    raw_line: str = "",
    is_simulated: bool = False,
    user=None,
    dedup_hash: str | None = None,
    trigger_detection: bool = True,
    analyze: bool = True,
    extra_hash: str = "",
) -> LoginEvent | None:
    """Create a login event if an equivalent one does not already exist."""
    timestamp = timestamp or timezone.now()
    if timezone.is_naive(timestamp):
        timestamp = timezone.make_aware(timestamp, timezone.get_current_timezone())
    if status not in AuthStatus.values:
        status = AuthStatus.INFO
    if event_type not in EventType.values:
        event_type = EventType.LOGIN_FAILED
    ip_address = normalize_ip(ip_address)
    username = (username or "unknown").strip()[:150]
    if user is None and username and source_system == "web":
        try:
            from apps.accounts.models import User

            user = User.objects.filter(username__iexact=username).first()
        except Exception:
            user = None

    dedup_hash = dedup_hash or hash_terms(
        source_system,
        ip_address,
        username,
        timestamp.isoformat(),
        event_type,
        raw_line[:400],
        extra_hash,
    )

    existing = LoginEvent.objects.filter(dedup_hash=dedup_hash).first()
    if existing:
        return None

    event = LoginEvent.objects.create(
        username=username,
        user=user,
        ip_address=ip_address,
        timestamp=timestamp,
        status=status,
        event_type=event_type,
        auth_method=auth_method[:32],
        user_agent=user_agent[:4000],
        operating_system=operating_system[:64],
        source_system=source_system[:32],
        log_source=log_source,
        failure_reason=failure_reason[:255],
        is_simulated=is_simulated,
        raw_line=raw_line[:4000],
        dedup_hash=dedup_hash,
    )

    if analyze:
        try:
            from apps.detection.risk import evaluate_event_risk

            evaluate_event_risk(event)
        except Exception:
            logger.exception("Risk scoring failed for event %s", event.pk)

    if trigger_detection:
        try:
            from apps.detection.services import run_automatic_detection

            run_automatic_detection()
        except Exception:
            logger.exception("Automatic detection failed after event %s", event.pk)

    return event
