from django.contrib.auth.models import AbstractUser
from django.db import models


class Role(models.TextChoices):
    ADMIN = "ADMIN", "Administrator"
    ANALYST = "ANALYST", "Security Analyst"
    VIEWER = "VIEWER", "Viewer"


ROLE_BADGE = {
    Role.ADMIN: "badge-critical",
    Role.ANALYST: "badge-info",
    Role.VIEWER: "badge-neutral",
}


class User(AbstractUser):
    """Custom user with a SOC role attached.

    Superusers are always treated as administrators, so the built-in
    ``createsuperuser`` flow produces a usable admin account.
    """

    role = models.CharField(max_length=16, choices=Role.choices, default=Role.VIEWER)
    display_name = models.CharField(max_length=120, blank=True)
    phone = models.CharField(max_length=30, blank=True)
    department = models.CharField(max_length=120, blank=True)
    job_title = models.CharField(max_length=120, blank=True)
    must_change_password = models.BooleanField(default=False)
    last_password_change = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["username"]

    def save(self, *args, **kwargs):
        if self.is_superuser:
            self.role = Role.ADMIN
        super().save(*args, **kwargs)

    # --- Role helpers -----------------------------------------------------
    @property
    def is_admin_role(self) -> bool:
        return self.is_superuser or self.role == Role.ADMIN

    @property
    def is_analyst(self) -> bool:
        return self.role == Role.ANALYST

    @property
    def is_viewer(self) -> bool:
        return self.role == Role.VIEWER

    @property
    def can_manage_security(self) -> bool:
        return self.is_admin_role

    @property
    def can_manage_incidents(self) -> bool:
        return self.is_admin_role or self.is_analyst

    @property
    def can_view_audit(self) -> bool:
        return self.is_admin_role

    @property
    def role_badge(self) -> str:
        return ROLE_BADGE.get(self.role, "badge-neutral")

    @property
    def initials(self) -> str:
        source = self.display_name or self.get_full_name() or self.username
        parts = [p for p in source.replace("_", " ").split() if p]
        if len(parts) >= 2:
            return (parts[0][0] + parts[1][0]).upper()
        return source[:2].upper()

    def __str__(self) -> str:
        return self.username
