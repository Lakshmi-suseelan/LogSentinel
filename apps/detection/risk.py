"""Explainable risk scoring for individual authentication events."""
from __future__ import annotations

import logging
from datetime import timedelta

from django.utils import timezone

from apps.monitoring.models import AuthStatus, EventType, LoginEvent, RiskLevel
from apps.settings_manager.services import get_security_settings

logger = logging.getLogger(__name__)


def risk_level_for_score(score: int) -> str:
    if score >= 75:
        return RiskLevel.CRITICAL
    if score >= 50:
        return RiskLevel.HIGH
    if score >= 25:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


def _country_for(ip: str | None) -> str:
    if not ip:
        return ""
    from apps.ip_intelligence.models import IPIntelligence

    intel = IPIntelligence.objects.filter(ip=ip, success=True).only("country").first()
    return (intel.country if intel else "") or ""


def evaluate_event_risk(event: LoginEvent, persist: bool = True) -> LoginEvent:
    """Compute a 0-100 risk score with human-readable reasons.

    The score is intentionally conservative: a new IP or an off-hours login on
    its own stays low/medium and is treated as context, not an attack.
    """
    cfg = get_security_settings()
    score = 0
    reasons: list[str] = []
    now = timezone.now()
    lookback = event.timestamp - timedelta(minutes=30)

    if event.status == AuthStatus.FAILURE:
        score += 5
        reasons.append("Authentication attempt failed.")
    if event.event_type in {EventType.INVALID_USER, EventType.ACCOUNT_LOCKOUT}:
        score += 5
        reasons.append("Attempt used an unknown/invalid identity or lockout state.")

    if event.ip_address:
        recent_failures = (
            LoginEvent.objects.filter(
                ip_address=event.ip_address,
                status=AuthStatus.FAILURE,
                timestamp__gte=lookback,
                timestamp__lte=event.timestamp,
            )
            .exclude(pk=event.pk)
            .count()
        )
        if recent_failures >= 3:
            contribution = min(cfg.risk_weight_recent_failures, recent_failures * 2)
            score += contribution
            reasons.append(
                f"{recent_failures} other failed attempt(s) from this IP in the last 30 minutes."
            )

        from apps.ip_intelligence.services import is_ip_blocked, is_ip_watched

        if is_ip_watched(event.ip_address):
            score += cfg.risk_weight_watchlist
            reasons.append("Source IP is on the security watchlist.")
        if is_ip_blocked(event.ip_address):
            score += cfg.risk_weight_blocklist
            reasons.append("Source IP is administratively blocklisted.")

    if event.status == AuthStatus.SUCCESS:
        if event.ip_address:
            prior_successes = LoginEvent.objects.filter(
                username__iexact=event.username,
                status=AuthStatus.SUCCESS,
                timestamp__lt=event.timestamp,
            )
            if prior_successes.exists():
                seen_ip_before = prior_successes.filter(
                    ip_address=event.ip_address
                ).exists()
                if not seen_ip_before:
                    score += cfg.risk_weight_new_ip
                    reasons.append(
                        "First successful login from this IP address for this account."
                    )

        current_country = _country_for(event.ip_address)
        if current_country:
            recent_ips = (
                LoginEvent.objects.filter(
                    username__iexact=event.username,
                    status=AuthStatus.SUCCESS,
                    timestamp__gte=event.timestamp - timedelta(hours=24),
                    timestamp__lt=event.timestamp,
                )
                .exclude(ip_address__isnull=True)
                .values_list("ip_address", flat=True)
                .distinct()[:15]
            )
            if recent_ips:
                from apps.ip_intelligence.models import IPIntelligence

                countries = set(
                    IPIntelligence.objects.filter(
                        ip__in=list(recent_ips), success=True
                    ).values_list("country", flat=True)
                )
                countries.discard("")
                if countries and current_country not in countries:
                    score += cfg.risk_weight_country_change
                    reasons.append(
                        f"Successful login from {current_country}, differing from recent "
                        "login countries for this account."
                    )

    try:
        local_hour = timezone.localtime(event.timestamp).hour
        if cfg.is_off_hours(local_hour):
            score += cfg.risk_weight_off_hours
            reasons.append(
                f"Login occurred outside normal hours ({cfg.off_hours_label} configured off-hours)."
            )
    except Exception:  # pragma: no cover - essentially impossible
        pass

    score = max(0, min(100, score))
    event.risk_score = score
    event.risk_level = risk_level_for_score(score)
    event.risk_reasons = reasons
    if persist:
        event.save(update_fields=["risk_score", "risk_level", "risk_reasons"])
    return event
