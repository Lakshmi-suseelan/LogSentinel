import secrets

from django.conf import settings
from django.db import models
from django.urls import reverse
from django.utils import timezone

from apps.monitoring.models import RISK_BADGES, RiskLevel


class IncidentStatus(models.TextChoices):
    OPEN = "OPEN", "Open"
    IN_PROGRESS = "IN_PROGRESS", "In Progress"
    CONTAINED = "CONTAINED", "Contained"
    RESOLVED = "RESOLVED", "Resolved"
    CLOSED = "CLOSED", "Closed"


STATUS_INCIDENT_BADGES = {
    IncidentStatus.OPEN: "badge-high",
    IncidentStatus.IN_PROGRESS: "badge-medium",
    IncidentStatus.CONTAINED: "badge-info",
    IncidentStatus.RESOLVED: "badge-low",
    IncidentStatus.CLOSED: "badge-neutral",
}


def generate_incident_id() -> str:
    stamp = timezone.localdate().strftime("%Y%m%d")
    for _ in range(50):
        candidate = f"INC-{stamp}-{secrets.token_hex(2).upper()}"
        if not Incident.objects.filter(incident_id=candidate).exists():
            return candidate
    return f"INC-{stamp}-{secrets.token_hex(4).upper()}"


class Incident(models.Model):
    incident_id = models.CharField(
        max_length=32, unique=True, editable=False, default=generate_incident_id
    )
    title = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    severity = models.CharField(
        max_length=10, choices=RiskLevel.choices, default=RiskLevel.MEDIUM
    )
    status = models.CharField(
        max_length=16, choices=IncidentStatus.choices, default=IncidentStatus.OPEN
    )
    assigned_to = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="assigned_incidents",
    )
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="created_incidents",
    )
    source_ip = models.GenericIPAddressField(null=True, blank=True)
    username = models.CharField(max_length=150, blank=True)
    resolution_summary = models.TextField(blank=True)
    alerts = models.ManyToManyField(
        "alerts.Alert", blank=True, related_name="incidents"
    )
    events = models.ManyToManyField(
        "monitoring.LoginEvent", blank=True, related_name="incidents"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    closed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["status", "-created_at"])]

    def __str__(self) -> str:
        return f"{self.incident_id} — {self.title}"

    def get_absolute_url(self):
        return reverse("incidents:detail", args=[self.pk])

    @property
    def severity_badge(self) -> str:
        return RISK_BADGES.get(self.severity, "badge-neutral")

    @property
    def status_badge(self) -> str:
        return STATUS_INCIDENT_BADGES.get(self.status, "badge-neutral")

    @property
    def is_open(self) -> bool:
        return self.status in {
            IncidentStatus.OPEN,
            IncidentStatus.IN_PROGRESS,
            IncidentStatus.CONTAINED,
        }


class IncidentNote(models.Model):
    incident = models.ForeignKey(
        Incident, on_delete=models.CASCADE, related_name="notes"
    )
    author = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="incident_notes",
    )
    note = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.incident.incident_id}: {self.note[:60]}"


class IncidentTimeline(models.Model):
    incident = models.ForeignKey(
        Incident, on_delete=models.CASCADE, related_name="timeline"
    )
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="incident_timeline",
    )
    action = models.CharField(max_length=120)
    description = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.incident.incident_id}: {self.action}"
