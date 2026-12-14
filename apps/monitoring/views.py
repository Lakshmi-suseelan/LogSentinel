import csv
from datetime import datetime, timedelta

from django.db.models import Count, Q
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, render
from django.utils import timezone
from django.utils.dateparse import parse_date
from django.core.paginator import Paginator

from apps.accounts.permissions import role_required
from apps.accounts.models import Role

from .models import AuthStatus, EventType, LoginEvent, RiskLevel


SORT_FIELDS = {
    "timestamp": "timestamp",
    "-timestamp": "-timestamp",
    "username": "username",
    "-username": "-username",
    "ip": "ip_address",
    "-ip": "-ip_address",
    "risk": "risk_score",
    "-risk": "-risk_score",
}


def filtered_events(request):
    qs = LoginEvent.objects.select_related("user", "log_source")
    q = (request.GET.get("q") or "").strip()
    if q:
        qs = qs.filter(
            Q(username__icontains=q)
            | Q(ip_address__icontains=q)
            | Q(failure_reason__icontains=q)
            | Q(user_agent__icontains=q)
        )
    status = request.GET.get("status") or ""
    if status in AuthStatus.values:
        qs = qs.filter(status=status)
    event_type = request.GET.get("event_type") or ""
    if event_type in EventType.values:
        qs = qs.filter(event_type=event_type)
    risk = request.GET.get("risk") or ""
    if risk in RiskLevel.values:
        qs = qs.filter(risk_level=risk)
    source = request.GET.get("source") or ""
    if source:
        qs = qs.filter(source_system=source)
    simulated = request.GET.get("simulated") or ""
    if simulated == "simulated":
        qs = qs.filter(is_simulated=True)
    elif simulated == "real":
        qs = qs.filter(is_simulated=False)

    start = parse_date(request.GET.get("start") or "")
    end = parse_date(request.GET.get("end") or "")
    if start:
        qs = qs.filter(
            timestamp__gte=timezone.make_aware(
                datetime.combine(start, datetime.min.time()),
                timezone.get_current_timezone(),
            )
        )
    if end:
        qs = qs.filter(
            timestamp__lt=timezone.make_aware(
                datetime.combine(end + timedelta(days=1), datetime.min.time()),
                timezone.get_current_timezone(),
            )
        )

    sort = request.GET.get("sort") or "-timestamp"
    qs = qs.order_by(SORT_FIELDS.get(sort, "-timestamp"))
    return qs


@role_required(Role.ADMIN, Role.ANALYST, Role.VIEWER)
def activity_list(request):
    qs = filtered_events(request)
    paginator = Paginator(qs, 25)
    page = paginator.get_page(request.GET.get("page"))
    sources = (
        LoginEvent.objects.values_list("source_system", flat=True)
        .distinct()
        .order_by("source_system")
    )
    return render(
        request,
        "monitoring/activity_list.html",
        {
            "page_obj": page,
            "total_count": qs.count(),
            "event_types": EventType.choices,
            "risk_levels": RiskLevel.choices,
            "sources": sources,
            "active_nav": "activity",
            "filters": {
                "q": request.GET.get("q", ""),
                "status": request.GET.get("status", ""),
                "event_type": request.GET.get("event_type", ""),
                "risk": request.GET.get("risk", ""),
                "source": request.GET.get("source", ""),
                "simulated": request.GET.get("simulated", ""),
                "start": request.GET.get("start", ""),
                "end": request.GET.get("end", ""),
                "sort": request.GET.get("sort", "-timestamp"),
            },
        },
    )


@role_required(Role.ADMIN, Role.ANALYST, Role.VIEWER)
def activity_export(request):
    from apps.audit.models import AuditAction
    from apps.audit.services import log_audit

    qs = filtered_events(request)
    response = HttpResponse(content_type="text/csv")
    stamp = timezone.localdate().strftime("%Y%m%d")
    response["Content-Disposition"] = f'attachment; filename="login-activity-{stamp}.csv"'
    writer = csv.writer(response)
    writer.writerow(
        [
            "Timestamp",
            "Username",
            "IP",
            "Status",
            "Event type",
            "Source",
            "Auth method",
            "Risk score",
            "Risk level",
            "Failure reason",
            "Simulated",
        ]
    )
    for event in qs[:10000]:
        writer.writerow(
            [
                event.timestamp.isoformat(),
                event.username,
                event.ip_address or "",
                event.status,
                event.get_event_type_display(),
                event.source_label,
                event.auth_method,
                event.risk_score,
                event.risk_level,
                event.failure_reason,
                "yes" if event.is_simulated else "no",
            ]
        )
    log_audit(
        actor=request.user,
        action=AuditAction.REPORT_EXPORTED,
        description=f"Exported {min(qs.count(), 10000)} login activity rows to CSV.",
        request=request,
        target_type="Login Activity",
    )
    return response


@role_required(Role.ADMIN, Role.ANALYST, Role.VIEWER)
def event_detail(request, pk):
    event = get_object_or_404(
        LoginEvent.objects.select_related("user", "log_source"), pk=pk
    )
    related_alerts = event.triggered_alerts.all().order_by("-last_detected")[:10]
    same_ip = (
        LoginEvent.objects.filter(ip_address=event.ip_address)
        .exclude(pk=event.pk)
        .order_by("-timestamp")[:8]
        if event.ip_address
        else []
    )
    same_user = (
        LoginEvent.objects.filter(username__iexact=event.username)
        .exclude(pk=event.pk)
        .order_by("-timestamp")[:8]
    )
    return render(
        request,
        "monitoring/event_detail.html",
        {
            "event": event,
            "related_alerts": related_alerts,
            "same_ip_events": same_ip,
            "same_user_events": same_user,
            "active_nav": "activity",
        },
    )
