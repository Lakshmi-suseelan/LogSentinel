from django.conf import settings
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models


class SecuritySettings(models.Model):
    """Singleton configuration row (pk=1) managed by administrators."""

    monitoring_enabled = models.BooleanField(
        default=True, help_text="Master switch for automatic detection scans."
    )
    automatic_detection = models.BooleanField(
        default=True,
        help_text="Run a detection scan after new authentication events are recorded.",
    )
    alert_cooldown_minutes = models.PositiveIntegerField(
        default=30,
        validators=[MinValueValidator(1), MaxValueValidator(1440)],
        help_text="Cooldown before the same rule/subject can create another alert.",
    )
    off_hours_start = models.PositiveSmallIntegerField(
        default=0, validators=[MaxValueValidator(23)]
    )
    off_hours_end = models.PositiveSmallIntegerField(
        default=5, validators=[MaxValueValidator(23)]
    )

    risk_weight_new_ip = models.PositiveSmallIntegerField(default=15)
    risk_weight_off_hours = models.PositiveSmallIntegerField(default=10)
    risk_weight_recent_failures = models.PositiveSmallIntegerField(default=20)
    risk_weight_watchlist = models.PositiveSmallIntegerField(default=30)
    risk_weight_blocklist = models.PositiveSmallIntegerField(default=50)
    risk_weight_country_change = models.PositiveSmallIntegerField(default=25)

    login_rate_limit_attempts = models.PositiveSmallIntegerField(default=12)
    login_rate_limit_window_minutes = models.PositiveSmallIntegerField(default=5)
    session_timeout_minutes = models.PositiveIntegerField(default=30)

    geo_lookup_enabled = models.BooleanField(
        default=settings.DEFAULT_GEOIP_ENABLED,
        help_text="Allow public IP addresses to be sent to the free ip-api.com service.",
    )
    email_notifications_enabled = models.BooleanField(default=False)
    notification_recipients = models.TextField(
        blank=True,
        help_text="Comma separated email addresses for high/critical alert notifications.",
    )
    ingest_enabled = models.BooleanField(
        default=True, help_text="Allow the authenticated Linux collector ingestion endpoint."
    )

    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="settings_updates",
    )

    class Meta:
        verbose_name = "Security settings"
        verbose_name_plural = "Security settings"

    def __str__(self) -> str:
        return "Security settings"

    @property
    def off_hours_label(self) -> str:
        return f"{self.off_hours_start:02d}:00 – {self.off_hours_end:02d}:00"

    def is_off_hours(self, hour: int) -> bool:
        start, end = self.off_hours_start, self.off_hours_end
        if start == end:
            return False
        if start < end:
            return start <= hour < end
        return hour >= start or hour < end
