"""Alert creation with deduplication, notification and severity helpers."""
from __future__ import annotations

import logging
from datetime import timedelta

from django.conf import settings
from django.core.mail import send_mail
from django.db import transaction
from django.urls import reverse
from django.utils import timezone

from apps.monitoring.models import RiskLevel
from apps.settings_manager.services import get_security_settings

from .models import (
    ACTIVE_ALERT_STATUSES,
    SEVERITY_ORDER,
    Alert,
    AlertNote,
    AlertStatus,
    Notification,
    generate_alert_id,
)

logger = logging.getLogger(__name__)

SEVERITY_EMAILS = {RiskLevel.HIGH, RiskLevel.CRITICAL}


def max_severity(a: str, b: str) -> str:
    return a if SEVERITY_ORDER.get(a, 0) >= SEVERITY_ORDER.get(b, 0) else b


@transaction.atomic
def create_or_update_alert(
    *,
    rule,
    subject_key: str,
    title: str,
    description: str,
    severity: str,
    source_ip: str | None = None,
    username: str = "",
    events=(),
    first_detected=None,
    last_detected=None,
    recommended_steps: str = "",
):
    """Create an alert, or refresh an active one inside its cooldown window.

    Returns ``(alert, created)``.
    """
    now = timezone.now()
    cfg = get_security_settings()
    cooldown = (rule.effective_cooldown if rule else cfg.alert_cooldown_minutes) or 30
    cutoff = now - timedelta(minutes=cooldown)
    dedup_key = f"{rule.key if rule else 'MANUAL'}:{subject_key}"

    events = list(events)
    first_detected = first_detected or (
        events[0].timestamp if events else now
    )
    last_detected = last_detected or (
        events[-1].timestamp if events else now
    )

    existing = (
        Alert.objects.filter(
            dedup_key=dedup_key,
            status__in=ACTIVE_ALERT_STATUSES,
            last_detected__gte=cutoff,
        )
        .order_by("-last_detected")
        .first()
    )

    if existing:
        if last_detected > existing.last_detected:
            existing.last_detected = last_detected
        existing.severity = max_severity(existing.severity, severity)
        existing.save(update_fields=["last_detected", "severity", "updated_at"])
        if events:
            existing.events.add(*events[:200])
        existing.event_count = existing.events.count()
        existing.save(update_fields=["event_count"])
        return existing, False

    alert = Alert.objects.create(
        alert_id=generate_alert_id(),
        title=title,
        description=description,
        detection_type=rule.key if rule else "MANUAL",
        rule=rule,
        source_ip=source_ip,
        username=username[:150],
        first_detected=first_detected,
        last_detected=last_detected,
        event_count=len(events),
        severity=severity,
        recommended_steps=recommended_steps or (rule.recommended_steps if rule else ""),
        dedup_key=dedup_key,
    )
    if events:
        alert.events.add(*events[:200])
        alert.event_count = alert.events.count()
        alert.save(update_fields=["event_count"])

    AlertNote.objects.create(
        alert=alert,
        kind=AlertNote.Kind.SYSTEM,
        note=(
            f"Alert created by rule '{rule.name if rule else 'manual'}' with {alert.event_count} "
            f"related event(s)."
        ),
    )

    if severity in SEVERITY_EMAILS:
        notify_security_staff(alert)
        send_alert_email(alert)
    return alert, True


def notify_security_staff(alert: Alert) -> None:
    from apps.accounts.models import Role, User

    recipients = User.objects.filter(
        is_active=True, role__in=[Role.ADMIN, Role.ANALYST]
    )
    link = reverse("alerts:detail", args=[alert.pk])
    notifications = [
        Notification(
            user=user,
            alert=alert,
            message=f"{alert.severity.title()} alert: {alert.title}",
            severity=alert.severity,
            link=link,
        )
        for user in recipients
    ]
    Notification.objects.bulk_create(notifications, ignore_conflicts=True)


def send_alert_email(alert: Alert) -> None:
    cfg = get_security_settings()
    if not cfg.email_notifications_enabled:
        return
    recipients = [
        address.strip()
        for address in (cfg.notification_recipients or "").split(",")
        if address.strip()
    ]
    if not recipients:
        return
    try:
        send_mail(
            subject=f"[{settings.SITE_NAME}] {alert.severity} alert: {alert.title}",
            message=(
                f"{alert.description}\n\n"
                f"Alert: {alert.alert_id}\n"
                f"Severity: {alert.severity}\n"
                f"Source IP: {alert.source_ip or 'n/a'}\n"
                f"Username: {alert.username or 'n/a'}\n"
                f"Events: {alert.event_count}\n"
                f"First seen: {alert.first_detected}\n"
                f"Last seen: {alert.last_detected}\n"
            ),
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=recipients,
            fail_silently=True,
        )
    except Exception:  # pragma: no cover - notifications must not break detection
        logger.exception("Failed to send alert email")


def set_alert_status(alert: Alert, status: str, user, note: str = "") -> Alert:
    now = timezone.now()
    alert.status = status
    update_fields = ["status", "updated_at"]
    if status == AlertStatus.ACKNOWLEDGED:
        alert.acknowledged_by = user
        alert.acknowledged_at = now
        update_fields += ["acknowledged_by", "acknowledged_at"]
    if status in {AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE}:
        alert.resolved_by = user
        alert.resolved_at = now
        update_fields += ["resolved_by", "resolved_at"]
        if note:
            alert.resolution_note = note
            update_fields.append("resolution_note")
    alert.save(update_fields=update_fields)
    AlertNote.objects.create(
        alert=alert,
        author=user,
        kind=AlertNote.Kind.STATUS,
        note=f"Status changed to {alert.get_status_display()}." + (f" {note}" if note else ""),
    )
    return alert


def active_alert_count() -> int:
    return Alert.objects.filter(status__in=ACTIVE_ALERT_STATUSES).count()
