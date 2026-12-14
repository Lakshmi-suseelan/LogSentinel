from django.db import transaction
from django.utils import timezone

from .models import (
    Incident,
    IncidentStatus,
    IncidentTimeline,
    generate_incident_id,
)


@transaction.atomic
def create_incident(
    *,
    title: str,
    description: str = "",
    severity: str = "MEDIUM",
    created_by=None,
    assigned_to=None,
    source_ip: str | None = None,
    username: str = "",
    alerts=(),
    events=(),
    resolution_summary: str = "",
):
    incident = Incident.objects.create(
        incident_id=generate_incident_id(),
        title=title[:200],
        description=description,
        severity=severity,
        created_by=created_by,
        assigned_to=assigned_to,
        source_ip=source_ip,
        username=username[:150],
        resolution_summary=resolution_summary,
    )
    if alerts:
        incident.alerts.set(alerts)
    if events:
        incident.events.set(events)
    IncidentTimeline.objects.create(
        incident=incident,
        actor=created_by,
        action="Incident created",
        description=f"Severity {severity}. {description[:300]}",
    )
    return incident


def add_timeline(incident, actor, action, description=""):
    return IncidentTimeline.objects.create(
        incident=incident, actor=actor, action=action, description=description
    )


def assign_incident(incident, analyst, actor):
    incident.assigned_to = analyst
    incident.save(update_fields=["assigned_to", "updated_at"])
    add_timeline(
        incident,
        actor,
        "Assignment changed",
        f"Assigned to {analyst.username if analyst else 'unassigned'}.",
    )


def change_status(incident, status, actor, note=""):
    incident.status = status
    fields = ["status", "updated_at"]
    if status in {IncidentStatus.RESOLVED, IncidentStatus.CLOSED}:
        incident.closed_at = timezone.now()
        fields.append("closed_at")
    incident.save(update_fields=fields)
    add_timeline(
        incident,
        actor,
        "Status changed",
        f"Status set to {incident.get_status_display()}." + (f" {note}" if note else ""),
    )
