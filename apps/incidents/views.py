from django.contrib import messages
from django.core.paginator import Paginator
from django.db.models import Q
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from apps.accounts.models import Role
from apps.accounts.permissions import role_required
from apps.audit.models import AuditAction
from apps.audit.services import log_audit
from apps.monitoring.models import RiskLevel

from .forms import AssignForm, IncidentForm, IncidentStatusForm
from .models import Incident, IncidentNote, IncidentStatus
from .services import add_timeline, assign_incident, change_status, create_incident


@role_required(Role.ADMIN, Role.ANALYST, Role.VIEWER)
def incident_list(request):
    qs = Incident.objects.select_related("assigned_to", "created_by").order_by(
        "-created_at"
    )
    q = (request.GET.get("q") or "").strip()
    if q:
        qs = qs.filter(
            Q(incident_id__icontains=q)
            | Q(title__icontains=q)
            | Q(username__icontains=q)
            | Q(source_ip__icontains=q)
        )
    status = request.GET.get("status") or ""
    if status in IncidentStatus.values:
        qs = qs.filter(status=status)
    severity = request.GET.get("severity") or ""
    if severity in RiskLevel.values:
        qs = qs.filter(severity=severity)
    mine = request.GET.get("mine") or ""
    if mine == "1":
        qs = qs.filter(assigned_to=request.user)

    paginator = Paginator(qs, 20)
    page = paginator.get_page(request.GET.get("page"))
    counts = {
        "open": Incident.objects.filter(
            status__in=[
                IncidentStatus.OPEN,
                IncidentStatus.IN_PROGRESS,
                IncidentStatus.CONTAINED,
            ]
        ).count(),
        "mine": Incident.objects.filter(assigned_to=request.user)
        .exclude(status__in=[IncidentStatus.RESOLVED, IncidentStatus.CLOSED])
        .count(),
    }
    return render(
        request,
        "incidents/list.html",
        {
            "page_obj": page,
            "total_count": qs.count(),
            "statuses": IncidentStatus.choices,
            "severities": RiskLevel.choices,
            "counts": counts,
            "filters": {
                "q": q,
                "status": status,
                "severity": severity,
                "mine": mine,
            },
            "active_nav": "incidents",
            "page_title": "Incident Management",
        },
    )


@role_required(Role.ADMIN, Role.ANALYST)
def incident_create(request):
    form = IncidentForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        incident = form.save(commit=False)
        incident.created_by = request.user
        incident.save()
        add_timeline(
            incident,
            request.user,
            "Incident created",
            "Incident created manually from the incident management page.",
        )
        log_audit(
            actor=request.user,
            action=AuditAction.INCIDENT_CREATED,
            description=f"Incident {incident.incident_id} created manually.",
            request=request,
            target_type="Incident",
            target_id=incident.pk,
        )
        messages.success(request, f"Incident {incident.incident_id} created.")
        return redirect("incidents:detail", pk=incident.pk)
    return render(
        request,
        "incidents/form.html",
        {"form": form, "mode": "create", "active_nav": "incidents"},
    )


@role_required(Role.ADMIN, Role.ANALYST)
def incident_edit(request, pk):
    incident = get_object_or_404(Incident, pk=pk)
    form = IncidentForm(request.POST or None, instance=incident)
    if request.method == "POST" and form.is_valid():
        updated = form.save(commit=False)
        updated.save()
        add_timeline(
            incident, request.user, "Incident updated", "Incident details were edited."
        )
        messages.success(request, "Incident updated.")
        return redirect("incidents:detail", pk=incident.pk)
    return render(
        request,
        "incidents/form.html",
        {"form": form, "mode": "edit", "incident": incident, "active_nav": "incidents"},
    )


@role_required(Role.ADMIN, Role.ANALYST, Role.VIEWER)
def incident_detail(request, pk):
    incident = get_object_or_404(
        Incident.objects.select_related("assigned_to", "created_by"), pk=pk
    )
    notes = incident.notes.select_related("author").order_by("-created_at")
    timeline = incident.timeline.select_related("actor").order_by("-created_at")
    alerts = incident.alerts.select_related("rule").order_by("-last_detected")
    events = incident.events.select_related("log_source").order_by("-timestamp")[:30]
    analyst_form = AssignForm(initial={"assigned_to": incident.assigned_to})
    return render(
        request,
        "incidents/detail.html",
        {
            "incident": incident,
            "notes": notes,
            "timeline": timeline,
            "alerts": alerts,
            "events": events,
            "analyst_form": analyst_form,
            "status_form": IncidentStatusForm(initial={"status": incident.status}),
            "statuses": IncidentStatus.choices,
            "active_nav": "incidents",
            "page_title": incident.incident_id,
        },
    )


@role_required(Role.ADMIN, Role.ANALYST)
@require_POST
def incident_add_note(request, pk):
    incident = get_object_or_404(Incident, pk=pk)
    note = (request.POST.get("note") or "").strip()
    if not note:
        messages.error(request, "Note cannot be empty.")
        return redirect("incidents:detail", pk=incident.pk)
    IncidentNote.objects.create(incident=incident, author=request.user, note=note)
    add_timeline(
        incident, request.user, "Investigation note added", note[:500]
    )
    log_audit(
        actor=request.user,
        action=AuditAction.INCIDENT_NOTE,
        description=f"Note added to incident {incident.incident_id}.",
        request=request,
        target_type="Incident",
        target_id=incident.pk,
    )
    messages.success(request, "Investigation note added.")
    return redirect("incidents:detail", pk=incident.pk)


@role_required(Role.ADMIN, Role.ANALYST)
@require_POST
def incident_assign(request, pk):
    incident = get_object_or_404(Incident, pk=pk)
    form = AssignForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Invalid assignee.")
        return redirect("incidents:detail", pk=incident.pk)
    analyst = form.cleaned_data["assigned_to"]
    assign_incident(incident, analyst, request.user)
    log_audit(
        actor=request.user,
        action=AuditAction.INCIDENT_ASSIGNED,
        description=(
            f"Incident {incident.incident_id} assigned to "
            f"{analyst.username if analyst else 'unassigned'}."
        ),
        request=request,
        target_type="Incident",
        target_id=incident.pk,
    )
    messages.success(request, "Incident assignment updated.")
    return redirect("incidents:detail", pk=incident.pk)


@role_required(Role.ADMIN, Role.ANALYST)
@require_POST
def incident_status(request, pk):
    incident = get_object_or_404(Incident, pk=pk)
    form = IncidentStatusForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Invalid status update.")
        return redirect("incidents:detail", pk=incident.pk)
    status = form.cleaned_data["status"]
    note = form.cleaned_data["note"]
    change_status(incident, status, request.user, note)
    if status in {IncidentStatus.RESOLVED, IncidentStatus.CLOSED} and note:
        incident.resolution_summary = note
        incident.save(update_fields=["resolution_summary"])
    log_audit(
        actor=request.user,
        action=AuditAction.INCIDENT_STATUS,
        description=f"Incident {incident.incident_id} status set to {incident.get_status_display()}.",
        request=request,
        target_type="Incident",
        target_id=incident.pk,
        metadata={"status": status},
    )
    messages.success(request, f"Incident marked as {incident.get_status_display()}.")
    return redirect("incidents:detail", pk=incident.pk)
