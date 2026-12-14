import secrets

from django.conf import settings
from django.db import models
from django.urls import reverse
from django.utils import timezone

from apps.monitoring.models import RISK_BADGES, LoginEvent, RiskLevel


class AlertStatus(models.TextChoices):
    NEW = "NEW", "New"
    ACKNOWLEDGED = "ACKNOWLEDGED", "Acknowledged"
    INVESTIGATING = "INVESTIGATING", "Investigating"
    RESOLVED = "RESOLVED", "Resolved"
    FALSE_POSITIVE = "FALSE_POSITIVE", "False positive"


ACTIVE_ALERT_STATUSES = (
    AlertStatus.NEW,
    AlertStatus.ACKNOWLEDGED,
    AlertStatus.INVESTIGATING,
)

STATUS_ALERT_BADGES = {
    AlertStatus.NEW: "badge-high",
    AlertStatus.ACKNOWLEDGED: "badge-medium",
    AlertStatus.INVESTIGATING: "badge-info",
    AlertStatus.RESOLVED: "badge-low",
    AlertStatus.FALSE_POSITIVE: "badge-neutral",
}

SEVERITY_ORDER = {
    RiskLevel.LOW: 1,
    RiskLevel.MEDIUM: 2,
    RiskLevel.HIGH: 3,
    RiskLevel.CRITICAL: 4,
}


def generate_alert_id() -> str:
    stamp = timezone.localdate().strftime("%Y%m%d")
    while True:
        candidate = f"ALT-{stamp}-{secrets.token_hex(2).upper()}"
        if not Alert.objects.filter(alert_id=candidate).exists():
            return candidate


class Alert(models.Model):
    alert_id = models.CharField(
        max_length=32, unique=True, editable=False, default=generate_alert_id
    )
    title = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    detection_type = models.CharField(max_length=48, db_index=True)
    rule = models.ForeignKey(
        "detection.DetectionRule",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="alerts",
    )
    source_ip = models.GenericIPAddressField(null=True, blank=True, db_index=True)
    username = models.CharField(max_length=150, blank=True, db_index=True)
    first_detected = models.DateTimeField(default=timezone.now)
    last_detected = models.DateTimeField(default=timezone.now)
    event_count = models.PositiveIntegerField(default=0)
    severity = models.CharField(max_length=10, choices=RiskLevel.choices)
    status = models.CharField(
        max_length=16, choices=AlertStatus.choices, default=AlertStatus.NEW, db_index=True
    )
    recommended_steps = models.TextField(blank=True)
    dedup_key = models.CharField(max_length=255, db_index=True)
    events = models.ManyToManyField(
        LoginEvent, related_name="triggered_alerts", blank=True
    )
    acknowledged_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="acknowledged_alerts",
    )
    acknowledged_at = models.DateTimeField(null=True, blank=True)
    resolved_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="resolved_alerts",
    )
    resolved_at = models.DateTimeField(null=True, blank=True)
    resolution_note = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-last_detected"]
        indexes = [
            models.Index(fields=["status", "-last_detected"]),
            models.Index(fields=["severity", "status"]),
            models.Index(fields=["dedup_key", "-last_detected"]),
        ]

    def __str__(self) -> str:
        return f"{self.alert_id} — {self.title}"

    def get_absolute_url(self):
        return reverse("alerts:detail", args=[self.pk])

    @property
    def severity_badge(self) -> str:
        return RISK_BADGES.get(self.severity, "badge-neutral")

    @property
    def status_badge(self) -> str:
        return STATUS_ALERT_BADGES.get(self.status, "badge-neutral")

    @property
    def is_active(self) -> bool:
        return self.status in ACTIVE_ALERT_STATUSES

    @property
    def severity_rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 0)


class AlertNote(models.Model):
    class Kind(models.TextChoices):
        NOTE = "NOTE", "Investigation note"
        STATUS = "STATUS", "Status change"
        ASSIGNED = "ASSIGNED", "Assignment"
        SYSTEM = "SYSTEM", "System"

    alert = models.ForeignKey(Alert, on_delete=models.CASCADE, related_name="notes")
    author = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="alert_notes",
    )
    kind = models.CharField(max_length=10, choices=Kind.choices, default=Kind.NOTE)
    note = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.alert.alert_id}: {self.note[:60]}"


class Notification(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name="notifications",
        help_text="Blank means the notification is broadcast to security staff.",
    )
    alert = models.ForeignKey(
        Alert, null=True, blank=True, on_delete=models.CASCADE, related_name="notifications"
    )
    message = models.CharField(max_length=255)
    severity = models.CharField(
        max_length=10, choices=RiskLevel.choices, default=RiskLevel.MEDIUM
    )
    link = models.CharField(max_length=300, blank=True)
    is_read = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return self.message

    @property
    def severity_badge(self) -> str:
        return RISK_BADGES.get(self.severity, "badge-neutral")
