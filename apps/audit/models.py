from django.conf import settings
from django.db import models


class AuditAction(models.TextChoices):
    AUTH_LOGIN = "AUTH_LOGIN", "Administrator login"
    AUTH_LOGOUT = "AUTH_LOGOUT", "Administrator logout"
    USER_CREATED = "USER_CREATED", "User created"
    USER_UPDATED = "USER_UPDATED", "User updated"
    USER_DEACTIVATED = "USER_DEACTIVATED", "User deactivated"
    USER_REACTIVATED = "USER_REACTIVATED", "User reactivated"
    ROLE_CHANGED = "ROLE_CHANGED", "Role changed"
    PASSWORD_SET = "PASSWORD_SET", "Password set/reset"
    PROFILE_UPDATED = "PROFILE_UPDATED", "Profile updated"
    RULE_UPDATED = "RULE_UPDATED", "Detection rule updated"
    SETTINGS_UPDATED = "SETTINGS_UPDATED", "Security settings updated"
    ALERT_ACKNOWLEDGED = "ALERT_ACKNOWLEDGED", "Alert acknowledged"
    ALERT_STATUS = "ALERT_STATUS", "Alert status changed"
    ALERT_NOTE = "ALERT_NOTE", "Alert note added"
    INCIDENT_CREATED = "INCIDENT_CREATED", "Incident created"
    INCIDENT_ASSIGNED = "INCIDENT_ASSIGNED", "Incident assigned"
    INCIDENT_STATUS = "INCIDENT_STATUS", "Incident status changed"
    INCIDENT_NOTE = "INCIDENT_NOTE", "Incident note added"
    WATCHLIST_ADD = "WATCHLIST_ADD", "IP added to watchlist"
    WATCHLIST_REMOVE = "WATCHLIST_REMOVE", "IP removed from watchlist"
    BLOCKLIST_ADD = "BLOCKLIST_ADD", "IP blocklisted"
    BLOCKLIST_REMOVE = "BLOCKLIST_REMOVE", "IP unblocked"
    LOG_SOURCE_CREATED = "LOG_SOURCE_CREATED", "Log source created"
    LOG_SOURCE_UPDATED = "LOG_SOURCE_UPDATED", "Log source updated"
    LOG_IMPORTED = "LOG_IMPORTED", "Sample log imported"
    LOG_COLLECTED = "LOG_COLLECTED", "Log source collected"
    INGEST_ACCEPTED = "INGEST_ACCEPTED", "Collector ingestion accepted"
    DETECTION_RUN = "DETECTION_RUN", "Detection scan executed"
    REPORT_EXPORTED = "REPORT_EXPORTED", "Report exported"
    IP_LOOKUP = "IP_LOOKUP", "IP intelligence lookup"


class AuditLog(models.Model):
    """Immutable administrative audit trail.

    Rows can be created but never updated or deleted through the models or the
    web application.
    """

    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="audit_entries",
    )
    actor_username = models.CharField(max_length=150, blank=True)
    action = models.CharField(max_length=40, choices=AuditAction.choices, db_index=True)
    target_type = models.CharField(max_length=60, blank=True)
    target_id = models.CharField(max_length=80, blank=True)
    description = models.TextField(blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["action", "-created_at"])]

    def __str__(self) -> str:
        return f"{self.created_at:%Y-%m-%d %H:%M} {self.action} by {self.actor_username}"

    def save(self, *args, **kwargs):
        if self.pk:
            raise ValueError("Audit log records are immutable.")
        return super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise ValueError("Audit log records cannot be deleted through the application.")
