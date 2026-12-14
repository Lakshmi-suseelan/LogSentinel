from django.conf import settings
from django.db import models
from django.urls import reverse


class SourceType(models.TextChoices):
    WEB = "WEB", "Django web application"
    LINUX_AUTH = "LINUX_AUTH", "/var/log/auth.log"
    SYSTEMD_JOURNAL = "SYSTEMD_JOURNAL", "systemd journal (journalctl)"
    SAMPLE = "SAMPLE", "Sample / uploaded log"
    API = "API", "Remote collector API"


class SourceHealth(models.TextChoices):
    HEALTHY = "HEALTHY", "Healthy"
    STALE = "STALE", "Stale"
    PERMISSION_ERROR = "PERMISSION_ERROR", "Permission denied"
    MISSING = "MISSING", "File missing"
    ERROR = "ERROR", "Error"
    NEVER_COLLECTED = "NEVER_COLLECTED", "Not collected yet"
    DISABLED = "DISABLED", "Disabled"


HEALTH_BADGES = {
    SourceHealth.HEALTHY: "badge-low",
    SourceHealth.STALE: "badge-medium",
    SourceHealth.PERMISSION_ERROR: "badge-high",
    SourceHealth.MISSING: "badge-high",
    SourceHealth.ERROR: "badge-high",
    SourceHealth.NEVER_COLLECTED: "badge-neutral",
    SourceHealth.DISABLED: "badge-neutral",
}


class LogSource(models.Model):
    """A configured authentication log source and its collection state."""

    name = models.CharField(max_length=120, unique=True)
    source_type = models.CharField(max_length=24, choices=SourceType.choices)
    hostname = models.CharField(max_length=120, blank=True)
    path = models.CharField(
        max_length=500,
        blank=True,
        help_text="Local path readable by the Django process (Linux auth.log or a sample file).",
    )
    is_active = models.BooleanField(default=True)
    health = models.CharField(
        max_length=24, choices=SourceHealth.choices, default=SourceHealth.NEVER_COLLECTED
    )
    status_message = models.CharField(max_length=500, blank=True)
    last_position = models.BigIntegerField(default=0)
    last_size = models.BigIntegerField(default=0)
    last_ingested_at = models.DateTimeField(null=True, blank=True)
    last_checked_at = models.DateTimeField(null=True, blank=True)
    last_event_at = models.DateTimeField(null=True, blank=True)
    events_ingested = models.PositiveIntegerField(default=0)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="log_sources",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]

    def __str__(self) -> str:
        return self.name

    def get_absolute_url(self):
        return reverse("log_collector:source_detail", args=[self.pk])

    @property
    def health_badge(self) -> str:
        if not self.is_active:
            return "badge-neutral"
        return HEALTH_BADGES.get(self.health, "badge-neutral")

    @property
    def is_web(self) -> bool:
        return self.source_type == SourceType.WEB

    @property
    def can_read_locally(self) -> bool:
        return bool(self.path) and self.source_type in {
            SourceType.LINUX_AUTH,
            SourceType.SAMPLE,
        }
