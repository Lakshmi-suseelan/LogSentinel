from django.conf import settings
from django.core.validators import validate_ipv46_address
from django.db import models
from django.urls import reverse
from django.utils import timezone


class IPIntelligence(models.Model):
    """Cached geolocation / ownership data for an IP address.

    Private or reserved addresses are never sent to external services; they are
    stored with ``is_public=False`` and an explanatory note.
    """

    ip = models.GenericIPAddressField(unique=True, validators=[validate_ipv46_address])
    is_public = models.BooleanField(default=True)
    country = models.CharField(max_length=120, blank=True)
    country_code = models.CharField(max_length=8, blank=True)
    region = models.CharField(max_length=120, blank=True)
    city = models.CharField(max_length=120, blank=True)
    isp = models.CharField(max_length=200, blank=True)
    org = models.CharField(max_length=200, blank=True)
    asn = models.CharField(max_length=120, blank=True)
    latitude = models.DecimalField(max_digits=9, decimal_places=4, null=True, blank=True)
    longitude = models.DecimalField(max_digits=9, decimal_places=4, null=True, blank=True)
    source = models.CharField(
        max_length=32, default="local", help_text="local, ip-api, simulated, manual"
    )
    success = models.BooleanField(default=False)
    note = models.CharField(max_length=300, blank=True)
    looked_up_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-updated_at"]
        verbose_name_plural = "IP intelligence"
        indexes = [models.Index(fields=["country"])]

    def __str__(self) -> str:
        return self.ip

    @property
    def display_location(self) -> str:
        parts = [self.city, self.region, self.country]
        label = ", ".join(part for part in parts if part)
        return label or "Unknown location"

    @property
    def is_simulated(self) -> bool:
        return self.source == "simulated"

    @property
    def reputation_label(self) -> str:
        from .services import is_ip_blocked, is_ip_watched

        if is_ip_blocked(self.ip):
            return "Blocklisted"
        if is_ip_watched(self.ip):
            return "Watchlisted"
        return "No reputation feed"

    @property
    def reputation_badge(self) -> str:
        label = self.reputation_label
        if label == "Blocklisted":
            return "badge-critical"
        if label == "Watchlisted":
            return "badge-high"
        return "badge-neutral"


class IPWatchlist(models.Model):
    ip = models.GenericIPAddressField(unique=True, validators=[validate_ipv46_address])
    description = models.CharField(max_length=200, blank=True)
    reason = models.TextField(blank=True)
    added_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="watchlist_entries",
    )
    is_active = models.BooleanField(default=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]
        verbose_name = "IP watchlist entry"

    def __str__(self) -> str:
        return self.ip

    def get_absolute_url(self):
        return reverse("ip_intelligence:detail", args=[self.ip])

    @property
    def is_expired(self) -> bool:
        return bool(self.expires_at and self.expires_at < timezone.now())


class IPBlocklist(models.Model):
    ip = models.GenericIPAddressField(unique=True, validators=[validate_ipv46_address])
    reason = models.TextField()
    added_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="blocklist_entries",
    )
    is_active = models.BooleanField(default=True)
    expires_at = models.DateTimeField(
        null=True, blank=True, help_text="Leave blank for a permanent application-level block."
    )
    blocked_at = models.DateTimeField(auto_now_add=True)
    unblocked_at = models.DateTimeField(null=True, blank=True)
    unblocked_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="unblocked_ips",
    )

    class Meta:
        ordering = ["-blocked_at"]
        verbose_name = "IP blocklist entry"

    def __str__(self) -> str:
        return self.ip

    @property
    def is_expired(self) -> bool:
        return bool(self.expires_at and self.expires_at < timezone.now())

    @property
    def is_currently_blocked(self) -> bool:
        return self.is_active and not self.is_expired
