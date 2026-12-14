import uuid

from django.conf import settings
from django.db import models
from django.urls import reverse
from django.utils import timezone


class AuthStatus(models.TextChoices):
    SUCCESS = "SUCCESS", "Success"
    FAILURE = "FAILURE", "Failure"
    INFO = "INFO", "Informational"


class EventType(models.TextChoices):
    LOGIN_SUCCESS = "LOGIN_SUCCESS", "Successful login"
    LOGIN_FAILED = "LOGIN_FAILED", "Failed login"
    LOGOUT = "LOGOUT", "Logout"
    SSH_SUCCESS = "SSH_SUCCESS", "SSH authentication success"
    SSH_FAILURE = "SSH_FAILURE", "SSH authentication failure"
    INVALID_USER = "INVALID_USER", "Invalid username"
    ACCOUNT_LOCKOUT = "ACCOUNT_LOCKOUT", "Account lockout"
    SESSION_OPENED = "SESSION_OPENED", "Session opened"
    SESSION_CLOSED = "SESSION_CLOSED", "Session closed"


class RiskLevel(models.TextChoices):
    LOW = "LOW", "Low"
    MEDIUM = "MEDIUM", "Medium"
    HIGH = "HIGH", "High"
    CRITICAL = "CRITICAL", "Critical"


RISK_BADGES = {
    RiskLevel.LOW: "badge-low",
    RiskLevel.MEDIUM: "badge-medium",
    RiskLevel.HIGH: "badge-high",
    RiskLevel.CRITICAL: "badge-critical",
}

STATUS_BADGES = {
    AuthStatus.SUCCESS: "badge-low",
    AuthStatus.FAILURE: "badge-high",
    AuthStatus.INFO: "badge-neutral",
}


class LoginEventQuerySet(models.QuerySet):
    def successful(self):
        return self.filter(status=AuthStatus.SUCCESS)

    def failed(self):
        return self.filter(status=AuthStatus.FAILURE)

    def suspicious(self):
        return self.filter(risk_level__in=[RiskLevel.HIGH, RiskLevel.CRITICAL])


class LoginEvent(models.Model):
    """A normalized authentication event from any monitored source."""

    event_id = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    username = models.CharField(max_length=150, db_index=True)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="login_events",
    )
    ip_address = models.GenericIPAddressField(null=True, blank=True, db_index=True)
    timestamp = models.DateTimeField(default=timezone.now, db_index=True)
    status = models.CharField(
        max_length=10, choices=AuthStatus.choices, default=AuthStatus.FAILURE
    )
    event_type = models.CharField(
        max_length=32, choices=EventType.choices, default=EventType.LOGIN_FAILED
    )
    auth_method = models.CharField(max_length=32, default="password")
    user_agent = models.TextField(blank=True)
    operating_system = models.CharField(max_length=64, blank=True)
    source_system = models.CharField(
        max_length=32, default="web",
        help_text="web, linux, sample, api",
    )
    log_source = models.ForeignKey(
        "log_collector.LogSource",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="events",
    )
    failure_reason = models.CharField(max_length=255, blank=True)
    risk_score = models.PositiveSmallIntegerField(default=0)
    risk_level = models.CharField(
        max_length=10, choices=RiskLevel.choices, default=RiskLevel.LOW
    )
    risk_reasons = models.JSONField(default=list, blank=True)
    is_simulated = models.BooleanField(
        default=False, help_text="True for demo/seed data, clearly flagged in the UI."
    )
    raw_line = models.TextField(blank=True)
    dedup_hash = models.CharField(max_length=64, unique=True)
    created_at = models.DateTimeField(auto_now_add=True)

    objects = LoginEventQuerySet.as_manager()

    class Meta:
        ordering = ["-timestamp"]
        indexes = [
            models.Index(fields=["-timestamp", "status"]),
            models.Index(fields=["ip_address", "-timestamp"]),
            models.Index(fields=["username", "-timestamp"]),
            models.Index(fields=["risk_level", "-timestamp"]),
        ]

    def __str__(self) -> str:
        return f"{self.username} @ {self.ip_address or 'unknown'} ({self.event_type})"

    def get_absolute_url(self):
        return reverse("monitoring:event_detail", args=[self.pk])

    @property
    def status_badge(self) -> str:
        return STATUS_BADGES.get(self.status, "badge-neutral")

    @property
    def risk_badge(self) -> str:
        return RISK_BADGES.get(self.risk_level, "badge-neutral")

    @property
    def is_ssh(self) -> bool:
        return self.source_system == "linux" or self.event_type in {
            EventType.SSH_SUCCESS,
            EventType.SSH_FAILURE,
        }

    @property
    def source_label(self) -> str:
        if self.log_source:
            return self.log_source.name
        return {
            "web": "Django web app",
            "linux": "Linux auth log",
            "sample": "Sample import",
            "api": "Collector API",
        }.get(self.source_system, self.source_system.title())
