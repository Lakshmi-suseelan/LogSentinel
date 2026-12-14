"""Rule based threat detection engine.

Every rule works only from stored LoginEvent rows and configurable thresholds.
Alerts are deduplicated through alert cooldown windows.
"""
from __future__ import annotations

import logging
from collections import Counter, defaultdict
from datetime import timedelta

from django.core.cache import cache
from django.db.models import Count
from django.utils import timezone

from apps.alerts.services import max_severity
from apps.monitoring.models import (
    AuthStatus,
    EventType,
    LoginEvent,
    RiskLevel,
)
from apps.settings_manager.services import get_security_settings

from .models import DEFAULT_RULES, DetectionRule

logger = logging.getLogger(__name__)

FAILURE_TYPES = [
    EventType.LOGIN_FAILED,
    EventType.SSH_FAILURE,
    EventType.INVALID_USER,
    EventType.ACCOUNT_LOCKOUT,
]
SUCCESS_TYPES = [EventType.LOGIN_SUCCESS, EventType.SSH_SUCCESS]

SUCCESS_STATUSES = (AuthStatus.SUCCESS,)
FAILURE_STATUSES = (AuthStatus.FAILURE,)


def ensure_default_rules() -> None:
    for definition in DEFAULT_RULES:
        payload = {k: v for k, v in definition.items() if k != "key"}
        DetectionRule.objects.get_or_create(key=definition["key"], defaults=payload)


def _rule_events(rule: DetectionRule, now, statuses=None):
    qs = LoginEvent.objects.filter(
        timestamp__gte=now - timedelta(minutes=rule.window_minutes),
        timestamp__lte=now,
    )
    if statuses:
        qs = qs.filter(status__in=statuses)
    return qs


def _make_alert(rule, **kwargs):
    from apps.alerts.services import create_or_update_alert

    return create_or_update_alert(
        rule=rule,
        severity=kwargs.pop("severity", rule.severity),
        recommended_steps=rule.recommended_steps,
        **kwargs,
    )


def _brute_force_ip(rule, now):
    created = updated = 0
    qs = _rule_events(rule, now).filter(
        status=AuthStatus.FAILURE, ip_address__isnull=False
    )
    rows = (
        qs.values("ip_address")
        .annotate(total=Count("id"))
        .filter(total__gte=rule.threshold)
        .order_by("-total")[:25]
    )
    for row in rows:
        ip = row["ip_address"]
        events = list(qs.filter(ip_address=ip).order_by("timestamp")[:300])
        if not events:
            continue
        usernames = Counter(event.username for event in events)
        targets = ", ".join(name for name, _ in usernames.most_common(4))
        severity = max_severity(
            rule.severity,
            RiskLevel.CRITICAL if row["total"] >= rule.threshold * 2 else RiskLevel.HIGH,
        )
        alert, is_new = _make_alert(
            rule,
            subject_key=ip,
            title=f"Brute-force attack from {ip}",
            description=(
                f"{row['total']} failed authentication attempts from {ip} within "
                f"{rule.window_minutes} minutes. Targeted accounts: {targets or 'unknown'}."
            ),
            source_ip=ip,
            username=usernames.most_common(1)[0][0],
            events=events,
            severity=severity,
        )
        created += int(is_new)
        updated += int(not is_new)
    return created, updated


def _brute_force_user(rule, now):
    created = updated = 0
    qs = _rule_events(rule, now).filter(status=AuthStatus.FAILURE)
    rows = (
        qs.exclude(username__in=["", "unknown"])
        .values("username")
        .annotate(total=Count("id"))
        .filter(total__gte=rule.threshold)
        .order_by("-total")[:25]
    )
    for row in rows:
        username = row["username"]
        events = list(qs.filter(username=username).order_by("timestamp")[:300])
        ip_counts = Counter(event.ip_address for event in events if event.ip_address)
        source_ip = ip_counts.most_common(1)[0][0] if ip_counts else None
        alert, is_new = _make_alert(
            rule,
            subject_key=username,
            title=f"Repeated failed logins against '{username}'",
            description=(
                f"{row['total']} failures against the account '{username}' in "
                f"{rule.window_minutes} minutes, primarily from "
                f"{source_ip or 'multiple/unknown sources'}."
            ),
            source_ip=source_ip,
            username=username,
            events=events,
        )
        created += int(is_new)
        updated += int(not is_new)
    return created, updated


def _multi_account_ip(rule, now):
    created = updated = 0
    qs = _rule_events(rule, now).filter(
        status=AuthStatus.FAILURE, ip_address__isnull=False
    ).exclude(username__in=["", "unknown"])
    rows = (
        qs.values("ip_address")
        .annotate(accounts=Count("username", distinct=True), attempts=Count("id"))
        .filter(accounts__gte=rule.threshold)
        .order_by("-accounts")[:25]
    )
    for row in rows:
        ip = row["ip_address"]
        events = list(qs.filter(ip_address=ip).order_by("timestamp")[:300])
        usernames = sorted({event.username for event in events})
        alert, is_new = _make_alert(
            rule,
            subject_key=ip,
            title=f"Multiple accounts targeted from {ip}",
            description=(
                f"{row['accounts']} distinct usernames were targeted from {ip} in "
                f"{rule.window_minutes} minutes ({row['attempts']} attempts). "
                f"Accounts include: {', '.join(usernames[:8])}."
            ),
            source_ip=ip,
            username=", ".join(usernames[:3]),
            events=events,
        )
        created += int(is_new)
        updated += int(not is_new)
    return created, updated


def _password_spray(rule, now):
    created = updated = 0
    max_per_user = rule.secondary_threshold or 3
    qs = _rule_events(rule, now).filter(
        status=AuthStatus.FAILURE, ip_address__isnull=False
    ).exclude(username__in=["", "unknown"])
    rows = (
        qs.values("ip_address")
        .annotate(accounts=Count("username", distinct=True), attempts=Count("id"))
        .filter(accounts__gte=rule.threshold)
        .order_by("-accounts")[:25]
    )
    for row in rows:
        ip = row["ip_address"]
        per_user = list(
            qs.filter(ip_address=ip).values("username").annotate(total=Count("id"))
        )
        if not per_user or max(item["total"] for item in per_user) > max_per_user:
            continue
        events = list(qs.filter(ip_address=ip).order_by("timestamp")[:300])
        usernames = [item["username"] for item in per_user]
        alert, is_new = _make_alert(
            rule,
            subject_key=ip,
            title=f"Password spraying pattern from {ip}",
            description=(
                f"{row['accounts']} accounts were targeted from {ip} with at most "
                f"{max_per_user} attempts per account within {rule.window_minutes} minutes. "
                f"Accounts: {', '.join(usernames[:10])}."
            ),
            source_ip=ip,
            username=", ".join(usernames[:3]),
            events=events,
        )
        created += int(is_new)
        updated += int(not is_new)
    return created, updated


def _success_after_failures(rule, now):
    created = updated = 0
    successes = list(
        LoginEvent.objects.filter(
            timestamp__gte=now - timedelta(minutes=rule.window_minutes),
            timestamp__lte=now,
            status=AuthStatus.SUCCESS,
            event_type__in=SUCCESS_TYPES,
            ip_address__isnull=False,
        ).order_by("timestamp")[:100]
    )
    for success in successes:
        failures = list(
            LoginEvent.objects.filter(
                ip_address=success.ip_address,
                status=AuthStatus.FAILURE,
                timestamp__gte=success.timestamp - timedelta(minutes=rule.window_minutes),
                timestamp__lt=success.timestamp,
            ).order_by("-timestamp")[:20]
        )
        if len(failures) < rule.threshold:
            continue
        failures.reverse()
        alert, is_new = _make_alert(
            rule,
            subject_key=f"{success.ip_address}:{success.username}",
            title=f"Successful login after failures ({success.username})",
            description=(
                f"Account '{success.username}' authenticated successfully from "
                f"{success.ip_address} after {len(failures)} failed attempts from the same IP. "
                "This may indicate a successful credential attack."
            ),
            source_ip=success.ip_address,
            username=success.username,
            events=failures + [success],
            first_detected=failures[0].timestamp,
            last_detected=success.timestamp,
            severity=RiskLevel.CRITICAL,
        )
        created += int(is_new)
        updated += int(not is_new)
    return created, updated


def _new_ip(rule, now):
    created = updated = 0
    successes = list(
        LoginEvent.objects.filter(
            timestamp__gte=now - timedelta(minutes=rule.window_minutes),
            status=AuthStatus.SUCCESS,
            event_type__in=SUCCESS_TYPES,
            ip_address__isnull=False,
        ).order_by("-timestamp")[:100]
    )
    for event in successes:
        history = LoginEvent.objects.filter(
            username__iexact=event.username,
            status=AuthStatus.SUCCESS,
            timestamp__lt=event.timestamp,
        )
        if history.count() < rule.threshold:
            continue
        if history.filter(ip_address=event.ip_address).exists():
            continue
        alert, is_new = _make_alert(
            rule,
            subject_key=f"{event.username}:{event.ip_address}",
            title=f"New login IP for '{event.username}'",
            description=(
                f"'{event.username}' signed in from {event.ip_address} for the first time. "
                "This is contextual and may be benign (new device, VPN or location)."
            ),
            source_ip=event.ip_address,
            username=event.username,
            events=[event],
        )
        created += int(is_new)
        updated += int(not is_new)
    return created, updated


def _unusual_time(rule, now):
    created = updated = 0
    cfg = get_security_settings()
    successes = LoginEvent.objects.filter(
        timestamp__gte=now - timedelta(minutes=rule.window_minutes),
        status=AuthStatus.SUCCESS,
        event_type__in=SUCCESS_TYPES,
    ).order_by("timestamp")
    grouped = defaultdict(list)
    for event in successes:
        local_hour = timezone.localtime(event.timestamp).hour
        if cfg.is_off_hours(local_hour):
            grouped[(event.username, timezone.localdate(event.timestamp))].append(event)
    for (username, day), events in grouped.items():
        alert, is_new = _make_alert(
            rule,
            subject_key=f"{username}:{day.isoformat()}",
            title=f"Off-hours login for '{username}'",
            description=(
                f"'{username}' signed in during the configured off-hours window "
                f"({cfg.off_hours_label}) on {day.isoformat()}."
            ),
            source_ip=events[-1].ip_address,
            username=username,
            events=events,
        )
        created += int(is_new)
        updated += int(not is_new)
    return created, updated


def _rapid_attempts(rule, now):
    created = updated = 0
    qs = _rule_events(rule, now).filter(ip_address__isnull=False)
    rows = (
        qs.values("ip_address")
        .annotate(total=Count("id"))
        .filter(total__gte=rule.threshold)
        .order_by("-total")[:25]
    )
    for row in rows:
        ip = row["ip_address"]
        events = list(qs.filter(ip_address=ip).order_by("timestamp")[:200])
        targets = Counter(event.username for event in events)
        alert, is_new = _make_alert(
            rule,
            subject_key=ip,
            title=f"Rapid authentication attempts from {ip}",
            description=(
                f"{row['total']} authentication attempts from {ip} within "
                f"{rule.window_minutes} minute(s)."
            ),
            source_ip=ip,
            username=targets.most_common(1)[0][0] if targets else "",
            events=events,
        )
        created += int(is_new)
        updated += int(not is_new)
    return created, updated


def _unusual_frequency(rule, now):
    created = updated = 0
    qs = _rule_events(rule, now).filter(
        status=AuthStatus.SUCCESS, event_type__in=SUCCESS_TYPES
    )
    rows = (
        qs.values("username")
        .annotate(total=Count("id"))
        .filter(total__gte=rule.threshold)
        .order_by("-total")[:20]
    )
    for row in rows:
        username = row["username"]
        events = list(qs.filter(username=username).order_by("timestamp")[:200])
        alert, is_new = _make_alert(
            rule,
            subject_key=username,
            title=f"Unusual login frequency for '{username}'",
            description=(
                f"'{username}' authenticated {row['total']} times in "
                f"{rule.window_minutes} minutes."
            ),
            source_ip=events[-1].ip_address if events else None,
            username=username,
            events=events,
        )
        created += int(is_new)
        updated += int(not is_new)
    return created, updated


def _impossible_travel(rule, now):
    from apps.ip_intelligence.models import IPIntelligence

    created = updated = 0
    successes = list(
        LoginEvent.objects.filter(
            timestamp__gte=now - timedelta(minutes=rule.window_minutes),
            status=AuthStatus.SUCCESS,
            event_type__in=SUCCESS_TYPES,
        ).order_by("timestamp")[:300]
    )
    intel = {
        item.ip: item
        for item in IPIntelligence.objects.filter(
            ip__in={event.ip_address for event in successes if event.ip_address},
            success=True,
        )
    }
    by_user = defaultdict(list)
    for event in successes:
        info = intel.get(event.ip_address)
        if info and info.country:
            by_user[event.username].append((event, info.country))
    now_ts = now
    for username, entries in by_user.items():
        for index in range(1, len(entries)):
            previous_event, previous_country = entries[index - 1]
            current_event, current_country = entries[index]
            if previous_country == current_country:
                continue
            if current_event.timestamp - previous_event.timestamp > timedelta(
                minutes=rule.window_minutes
            ):
                continue
            alert, is_new = _make_alert(
                rule,
                subject_key=username,
                title=f"Impossible travel indicator for '{username}'",
                description=(
                    f"'{username}' signed in from {previous_country} and {current_country} "
                    f"within {(current_event.timestamp - previous_event.timestamp).total_seconds() / 60:.0f} "
                    "minutes. Verify whether a VPN/proxy explains this."
                ),
                source_ip=current_event.ip_address,
                username=username,
                events=[previous_event, current_event],
                first_detected=previous_event.timestamp,
                last_detected=current_event.timestamp,
            )
            created += int(is_new)
            updated += int(not is_new)
            break
    return created, updated


def _watchlist_ip(rule, now):
    from apps.ip_intelligence.models import IPWatchlist

    created = updated = 0
    watched = [
        entry.ip
        for entry in IPWatchlist.objects.filter(is_active=True)
        if not entry.is_expired
    ]
    qs = _rule_events(rule, now).filter(ip_address__in=watched)
    for ip in watched:
        events = list(qs.filter(ip_address=ip).order_by("timestamp")[:200])
        if not events:
            continue
        alert, is_new = _make_alert(
            rule,
            subject_key=ip,
            title=f"Watchlisted IP activity: {ip}",
            description=f"{len(events)} authentication event(s) from watchlisted IP {ip}.",
            source_ip=ip,
            username=events[-1].username,
            events=events,
        )
        created += int(is_new)
        updated += int(not is_new)
    return created, updated


def _blocklist_ip(rule, now):
    from apps.ip_intelligence.models import IPBlocklist

    created = updated = 0
    blocked = [
        entry.ip
        for entry in IPBlocklist.objects.filter(is_active=True)
        if not entry.is_expired
    ]
    qs = _rule_events(rule, now).filter(ip_address__in=blocked)
    for ip in blocked:
        events = list(qs.filter(ip_address=ip).order_by("timestamp")[:200])
        if not events:
            continue
        alert, is_new = _make_alert(
            rule,
            subject_key=ip,
            title=f"Blocklisted IP activity: {ip}",
            description=f"{len(events)} authentication event(s) from blocklisted IP {ip}.",
            source_ip=ip,
            username=events[-1].username,
            events=events,
            severity=RiskLevel.CRITICAL,
        )
        created += int(is_new)
        updated += int(not is_new)
    return created, updated


HANDLERS = {
    "BRUTE_FORCE_IP": _brute_force_ip,
    "BRUTE_FORCE_USER": _brute_force_user,
    "MULTI_ACCOUNT_IP": _multi_account_ip,
    "PASSWORD_SPRAY": _password_spray,
    "SUCCESS_AFTER_FAILURES": _success_after_failures,
    "NEW_IP": _new_ip,
    "UNUSUAL_TIME": _unusual_time,
    "RAPID_ATTEMPTS": _rapid_attempts,
    "UNUSUAL_FREQUENCY": _unusual_frequency,
    "IMPOSSIBLE_TRAVEL": _impossible_travel,
    "WATCHLIST_IP": _watchlist_ip,
    "BLOCKLIST_IP": _blocklist_ip,
}


def run_detection(now=None):
    """Run every enabled rule. Safe to call repeatedly (alerts are deduplicated)."""
    now = now or timezone.now()
    config = get_security_settings()
    if not config.monitoring_enabled:
        return {"alerts_created": 0, "alerts_updated": 0, "rules_run": 0, "skipped": True}
    totals = {"alerts_created": 0, "alerts_updated": 0, "rules_run": 0, "errors": 0}
    for rule in DetectionRule.objects.filter(enabled=True):
        handler = HANDLERS.get(rule.key)
        if not handler:
            continue
        try:
            created, updated = handler(rule, now)
            totals["alerts_created"] += created
            totals["alerts_updated"] += updated
            totals["rules_run"] += 1
        except Exception:
            totals["errors"] += 1
            logger.exception("Detection rule %s failed", rule.key)
    logger.info("Detection run completed: %s", totals)
    return totals


def run_automatic_detection():
    """Throttled scan used after recording new web authentication events."""
    cfg = get_security_settings()
    if not cfg.monitoring_enabled or not cfg.automatic_detection:
        return None
    lock_key = "detection:auto_lock"
    if cache.get(lock_key):
        return None
    cache.set(lock_key, True, 10)
    return run_detection()
