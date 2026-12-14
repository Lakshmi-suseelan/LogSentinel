from collections import Counter
from datetime import timedelta

from django.db import connection
from django.db.models import Count
from django.db.models.functions import TruncDate
from django.http import JsonResponse
from django.shortcuts import render
from django.utils import timezone

from apps.accounts.permissions import role_required
from apps.accounts.models import Role
from apps.alerts.models import ACTIVE_ALERT_STATUSES, Alert
from apps.incidents.models import Incident, IncidentStatus
from apps.log_collector.models import LogSource
from apps.monitoring.models import AuthStatus, EventType, LoginEvent, RiskLevel

CHART_COLORS = {
    "success": "#34d399",
    "failure": "#f87171",
    "medium": "#fbbf24",
    "high": "#fb923c",
    "critical": "#f43f5e",
    "low": "#38bdf8",
}


def _last_days(days: int):
    today = timezone.localdate()
    return [today - timedelta(days=offset) for offset in range(days - 1, -1, -1)]


def _daily_series(days: int = 14):
    start_dt = timezone.make_aware(
        timezone.datetime.combine(
            timezone.localdate() - timedelta(days=days - 1), timezone.datetime.min.time()
        ),
        timezone.get_current_timezone(),
    )
    qs = LoginEvent.objects.filter(timestamp__gte=start_dt)
    rows = (
        qs.annotate(day=TruncDate("timestamp"))
        .values("day", "status")
        .annotate(total=Count("id"))
    )
    success = {}
    failed = {}
    for row in rows:
        if row["status"] == AuthStatus.SUCCESS:
            success[row["day"]] = row["total"]
        elif row["status"] == AuthStatus.FAILURE:
            failed[row["day"]] = row["total"]
    labels = _last_days(days)
    success_values = [success.get(day, 0) for day in labels]
    failed_values = [failed.get(day, 0) for day in labels]
    return {
        "labels": [day.strftime("%b %d") for day in labels],
        "success": success_values,
        "failed": failed_values,
        "datasets": [
            {
                "label": "Successful",
                "data": success_values,
                "color": CHART_COLORS["success"],
            },
            {
                "label": "Failed",
                "data": failed_values,
                "color": CHART_COLORS["failure"],
            },
        ],
    }


def overview(request):
    today_start = timezone.make_aware(
        timezone.datetime.combine(timezone.localdate(), timezone.datetime.min.time()),
        timezone.get_current_timezone(),
    )
    base = LoginEvent.objects.all()
    stats = {
        "total_events": base.count(),
        "successful": base.filter(status=AuthStatus.SUCCESS).count(),
        "failed": base.filter(status=AuthStatus.FAILURE).count(),
        "suspicious": base.filter(
            risk_level__in=[RiskLevel.HIGH, RiskLevel.CRITICAL]
        ).count(),
        "unique_ips": base.exclude(ip_address__isnull=True)
        .values("ip_address")
        .distinct()
        .count(),
        "active_alerts": Alert.objects.filter(status__in=ACTIVE_ALERT_STATUSES).count(),
        "open_incidents": Incident.objects.filter(
            status__in=[
                IncidentStatus.OPEN,
                IncidentStatus.IN_PROGRESS,
                IncidentStatus.CONTAINED,
            ]
        ).count(),
        "log_sources": LogSource.objects.filter(is_active=True).count(),
        "events_today": base.filter(timestamp__gte=today_start).count(),
        "simulated": base.filter(is_simulated=True).count(),
    }

    daily = _daily_series(14)
    severity_rows = (
        Alert.objects.filter(status__in=ACTIVE_ALERT_STATUSES)
        .values("severity")
        .annotate(total=Count("id"))
    )
    severity_counts = {row["severity"]: row["total"] for row in severity_rows}
    top_ips = list(
        base.filter(risk_level__in=[RiskLevel.HIGH, RiskLevel.CRITICAL])
        .exclude(ip_address__isnull=True)
        .values("ip_address")
        .annotate(total=Count("id"))
        .order_by("-total")[:7]
    )
    top_users = list(
        base.filter(status=AuthStatus.FAILURE)
        .exclude(username__in=["", "unknown"])
        .values("username")
        .annotate(total=Count("id"))
        .order_by("-total")[:7]
    )

    severity_values = [
        severity_counts.get(RiskLevel.CRITICAL, 0),
        severity_counts.get(RiskLevel.HIGH, 0),
        severity_counts.get(RiskLevel.MEDIUM, 0),
        severity_counts.get(RiskLevel.LOW, 0),
    ]
    chart_data = {
        "daily": daily,
        "severity": {
            "type": "doughnut",
            "labels": ["Critical", "High", "Medium", "Low"],
            "colors": [
                CHART_COLORS["critical"],
                CHART_COLORS["high"],
                CHART_COLORS["medium"],
                CHART_COLORS["low"],
            ],
            "datasets": [{"label": "Active alerts", "data": severity_values}],
        },
        "top_ips": {
            "labels": [row["ip_address"] for row in top_ips],
            "datasets": [
                {
                    "label": "High-risk events",
                    "data": [row["total"] for row in top_ips],
                    "color": CHART_COLORS["high"],
                }
            ],
        },
        "top_users": {
            "labels": [row["username"] for row in top_users],
            "datasets": [
                {
                    "label": "Failed attempts",
                    "data": [row["total"] for row in top_users],
                    "color": CHART_COLORS["failure"],
                }
            ],
        },
    }

    recent_events = base.select_related("log_source")[:10]
    recent_alerts = Alert.objects.select_related("rule")[:5]
    open_incidents = Incident.objects.filter(
        status__in=[IncidentStatus.OPEN, IncidentStatus.IN_PROGRESS, IncidentStatus.CONTAINED]
    ).select_related("assigned_to")[:5]

    return render(
        request,
        "dashboard/overview.html",
        {
            "stats": stats,
            "chart_data": chart_data,
            "recent_events": recent_events,
            "recent_alerts": recent_alerts,
            "open_incident_list": open_incidents,
            "active_nav": "overview",
            "page_title": "Security Overview",
        },
    )


@role_required(Role.ADMIN, Role.ANALYST, Role.VIEWER)
def analytics(request):
    try:
        days = int(request.GET.get("days", 30))
    except (TypeError, ValueError):
        days = 30
    days = days if days in {7, 30, 90} else 30
    start_date = timezone.localdate() - timedelta(days=days - 1)
    start_dt = timezone.make_aware(
        timezone.datetime.combine(start_date, timezone.datetime.min.time()),
        timezone.get_current_timezone(),
    )
    events = LoginEvent.objects.filter(timestamp__gte=start_dt)

    hourly = Counter(
        timezone.localtime(ts).hour for ts in events.values_list("timestamp", flat=True)
    )
    event_types = list(
        events.values("event_type").annotate(total=Count("id")).order_by("-total")
    )
    labels_map = dict(EventType.choices)
    sources = list(
        events.values("source_system").annotate(total=Count("id")).order_by("-total")
    )
    risks = list(events.values("risk_level").annotate(total=Count("id")))
    risk_counts = {row["risk_level"]: row["total"] for row in risks}
    simulated = events.filter(is_simulated=True).count()
    real = events.filter(is_simulated=False).count()
    top_users = list(
        events.exclude(username__in=["", "unknown"])
        .values("username")
        .annotate(total=Count("id"))
        .order_by("-total")[:10]
    )
    top_ips = list(
        events.exclude(ip_address__isnull=True)
        .values("ip_address")
        .annotate(total=Count("id"))
        .order_by("-total")[:10]
    )

    risk_values = [
        risk_counts.get(RiskLevel.LOW, 0),
        risk_counts.get(RiskLevel.MEDIUM, 0),
        risk_counts.get(RiskLevel.HIGH, 0),
        risk_counts.get(RiskLevel.CRITICAL, 0),
    ]
    chart_data = {
        "daily": _daily_series(days),
        "hourly": {
            "labels": [f"{hour:02d}:00" for hour in range(24)],
            "datasets": [
                {
                    "label": "Attempts",
                    "data": [hourly.get(hour, 0) for hour in range(24)],
                    "color": CHART_COLORS["low"],
                }
            ],
        },
        "event_types": {
            "type": "doughnut",
            "labels": [labels_map.get(row["event_type"], row["event_type"]) for row in event_types],
            "datasets": [
                {"label": "Events", "data": [row["total"] for row in event_types]}
            ],
        },
        "sources": {
            "labels": [row["source_system"].title() for row in sources],
            "datasets": [
                {
                    "label": "Events",
                    "data": [row["total"] for row in sources],
                    "color": "#a78bfa",
                }
            ],
        },
        "risk": {
            "type": "doughnut",
            "labels": ["Low", "Medium", "High", "Critical"],
            "colors": [
                CHART_COLORS["low"],
                CHART_COLORS["medium"],
                CHART_COLORS["high"],
                CHART_COLORS["critical"],
            ],
            "datasets": [{"label": "Events", "data": risk_values}],
        },
        "simulated": {
            "type": "doughnut",
            "labels": ["Collected events", "Simulated events"],
            "colors": [CHART_COLORS["success"], CHART_COLORS["medium"]],
            "datasets": [{"label": "Events", "data": [real, simulated]}],
        },
        "top_users": {
            "labels": [row["username"] for row in top_users],
            "datasets": [
                {
                    "label": "Events",
                    "data": [row["total"] for row in top_users],
                    "color": CHART_COLORS["low"],
                }
            ],
        },
        "top_ips": {
            "labels": [row["ip_address"] for row in top_ips],
            "datasets": [
                {
                    "label": "Events",
                    "data": [row["total"] for row in top_ips],
                    "color": CHART_COLORS["medium"],
                }
            ],
        },
    }
    summary = {
        "total": events.count(),
        "success": events.filter(status=AuthStatus.SUCCESS).count(),
        "failed": events.filter(status=AuthStatus.FAILURE).count(),
        "suspicious": events.filter(
            risk_level__in=[RiskLevel.HIGH, RiskLevel.CRITICAL]
        ).count(),
        "unique_ips": events.exclude(ip_address__isnull=True)
        .values("ip_address")
        .distinct()
        .count(),
        "simulated": simulated,
    }
    return render(
        request,
        "dashboard/analytics.html",
        {
            "chart_data": chart_data,
            "summary": summary,
            "days": days,
            "start_date": start_date,
            "active_nav": "analytics",
            "page_title": "Security Analytics",
        },
    )


def health_check(request):
    try:
        connection.ensure_connection()
        return JsonResponse({"status": "ok", "database": "ok"})
    except Exception:
        return JsonResponse({"status": "degraded", "database": "error"}, status=503)


def error_403(request, exception=None):
    return render(
        request,
        "errors/403.html",
        {"reason": "You do not have permission to access this resource."},
        status=403,
    )


def error_404(request, exception=None):
    return render(request, "errors/404.html", status=404)


def error_500(request):
    return render(request, "errors/500.html", status=500)
