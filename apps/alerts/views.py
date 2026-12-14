from django.contrib import messages
from django.core.paginator import Paginator
from django.db.models import Q
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from apps.accounts.models import Role
from apps.accounts.permissions import role_required
from apps.audit.models import AuditAction
from apps.audit.services import log_audit
from apps.detection.models import DetectionRule
from apps.incidents.models import IncidentStatus
from apps.incidents.services import create_incident
from apps.monitoring.models import RiskLevel

from .models import (
    ACTIVE_ALERT_STATUSES,
    Alert,
    AlertNote,
    AlertStatus,
    Notification,
)
from .services import set_alert_status


@role_required(Role.ADMIN, Role.ANALYST, Role.VIEWER)
def alert_list(request):
    qs = Alert.objects.select_related("rule").order_by("-last_detected")
    q = (request.GET.get("q") or "").strip()
    if q:
        qs = qs.filter(
            Q(alert_id__icontains=q)
            | Q(title__icontains=q)
            | Q(username__icontains=q)
            | Q(source_ip__icontains=q)
        )
    severity = request.GET.get("severity") or ""
    if severity in RiskLevel.values:
        qs = qs.filter(severity=severity)
    status = request.GET.get("status") or ""
    if status in AlertStatus.values:
        qs = qs.filter(status=status)
    detection_type = request.GET.get("detection_type") or ""
    if detection_type:
        qs = qs.filter(detection_type=detection_type)

    paginator = Paginator(qs, 20)
    page = paginator.get_page(request.GET.get("page"))
    rules = {rule.key: rule.name for rule in DetectionRule.objects.all()}
    detection_types = [
        (key, rules.get(key, key.replace("_", " ").title()))
        for key in Alert.objects.values_list("detection_type", flat=True).distinct()
        if key
    ]
    tab = request.GET.get("tab") or ""
    counts = {
        "active": Alert.objects.filter(status__in=ACTIVE_ALERT_STATUSES).count(),
        "critical": Alert.objects.filter(severity=RiskLevel.CRITICAL).count(),
        "new": Alert.objects.filter(status=AlertStatus.NEW).count(),
    }
    return render(
        request,
        "alerts/list.html",
        {
            "page_obj": page,
            "total_count": qs.count(),
            "severities": RiskLevel.choices,
            "statuses": AlertStatus.choices,
            "detection_types": detection_types,
            "counts": counts,
            "tab": tab,
            "filters": {
                "q": q,
                "severity": severity,
                "status": status,
                "detection_type": detection_type,
            },
            "active_nav": "alerts",
            "page_title": "Security Alerts",
        },
    )


@role_required(Role.ADMIN, Role.ANALYST, Role.VIEWER)
def alert_detail(request, pk):
    alert = get_object_or_404(
        Alert.objects.select_related("rule", "acknowledged_by", "resolved_by"), pk=pk
    )
    alert.notifications.filter(user=request.user, is_read=False).update(is_read=True)
    related_events = alert.events.select_related("log_source").order_by("-timestamp")[:25]
    notes = alert.notes.select_related("author").order_by("-created_at")
    incidents = alert.incidents.select_related("assigned_to").order_by("-created_at")
    return render(
        request,
        "alerts/detail.html",
        {
            "alert": alert,
            "related_events": related_events,
            "notes": notes,
            "incidents": incidents,
            "statuses": AlertStatus.choices,
            "active_nav": "alerts",
            "page_title": alert.alert_id,
        },
    )


@role_required(Role.ADMIN, Role.ANALYST)
@require_POST
def alert_update_status(request, pk):
    alert = get_object_or_404(Alert, pk=pk)
    status = request.POST.get("status")
    note = (request.POST.get("note") or "").strip()
    allowed = {
        AlertStatus.ACKNOWLEDGED,
        AlertStatus.INVESTIGATING,
        AlertStatus.RESOLVED,
        AlertStatus.FALSE_POSITIVE,
    }
    if status not in allowed:
        messages.error(request, "Invalid alert status.")
        return redirect("alerts:detail", pk=alert.pk)
    if status in {AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE} and not note:
        note = "Closed by " + request.user.username
    set_alert_status(alert, status, request.user, note=note)
    log_audit(
        actor=request.user,
        action=(
            AuditAction.ALERT_ACKNOWLEDGED
            if status == AlertStatus.ACKNOWLEDGED
            else AuditAction.ALERT_STATUS
        ),
        description=f"Alert {alert.alert_id} status set to {alert.get_status_display()}.",
        request=request,
        target_type="Alert",
        target_id=alert.pk,
        metadata={"status": status},
    )
    messages.success(request, f"Alert marked as {alert.get_status_display()}.")
    return redirect("alerts:detail", pk=alert.pk)


@role_required(Role.ADMIN, Role.ANALYST)
@require_POST
def alert_add_note(request, pk):
    alert = get_object_or_404(Alert, pk=pk)
    note = (request.POST.get("note") or "").strip()
    if not note:
        messages.error(request, "Investigation note cannot be empty.")
        return redirect("alerts:detail", pk=alert.pk)
    AlertNote.objects.create(alert=alert, author=request.user, note=note)
    log_audit(
        actor=request.user,
        action=AuditAction.ALERT_NOTE,
        description=f"Investigation note added to alert {alert.alert_id}.",
        request=request,
        target_type="Alert",
        target_id=alert.pk,
    )
    messages.success(request, "Investigation note added.")
    return redirect("alerts:detail", pk=alert.pk)


@role_required(Role.ADMIN, Role.ANALYST)
@require_POST
def alert_create_incident(request, pk):
    alert = get_object_or_404(Alert.objects.prefetch_related("events"), pk=pk)
    existing = alert.incidents.filter(
        status__in=[
            IncidentStatus.OPEN,
            IncidentStatus.IN_PROGRESS,
            IncidentStatus.CONTAINED,
        ]
    ).first()
    if existing:
        messages.info(
            request, f"This alert is already linked to incident {existing.incident_id}."
        )
        return redirect("incidents:detail", pk=existing.pk)

    incident = create_incident(
        title=f"Investigation: {alert.title}",
        description=(
            f"Created from alert {alert.alert_id} ({alert.get_severity_display()} severity).\n\n"
            f"{alert.description}"
        ),
        severity=alert.severity,
        created_by=request.user,
        source_ip=alert.source_ip,
        username=alert.username,
        alerts=[alert],
        events=list(alert.events.all()[:200]),
    )
    log_audit(
        actor=request.user,
        action=AuditAction.INCIDENT_CREATED,
        description=f"Incident {incident.incident_id} created from alert {alert.alert_id}.",
        request=request,
        target_type="Incident",
        target_id=incident.pk,
    )
    messages.success(request, f"Incident {incident.incident_id} created.")
    return redirect("incidents:detail", pk=incident.pk)


# ---------------------------------------------------------------------------
# In-app notifications
# ---------------------------------------------------------------------------
@role_required(Role.ADMIN, Role.ANALYST, Role.VIEWER)
def notification_list(request):
    notifications = Notification.objects.filter(user=request.user)[:100]
    return render(
        request,
        "notifications/list.html",
        {
            "notifications": notifications,
            "active_nav": "notifications",
            "page_title": "Notifications",
        },
    )


@role_required(Role.ADMIN, Role.ANALYST, Role.VIEWER)
@require_POST
def notification_mark_read(request, pk):
    notification = get_object_or_404(Notification, pk=pk, user=request.user)
    notification.is_read = True
    notification.save(update_fields=["is_read"])
    if notification.alert_id:
        return redirect("alerts:detail", pk=notification.alert_id)
    return redirect("alerts:notifications")


@role_required(Role.ADMIN, Role.ANALYST, Role.VIEWER)
@require_POST
def notifications_mark_all_read(request):
    Notification.objects.filter(user=request.user, is_read=False).update(is_read=True)
    messages.success(request, "All notifications marked as read.")
    return redirect("alerts:notifications")
