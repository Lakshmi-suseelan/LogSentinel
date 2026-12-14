"""Generate data-driven reports from stored security events."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta

from django.db.models import Count
from django.db.models.functions import TruncDate
from django.utils import timezone
from django.utils.dateparse import parse_date

from apps.alerts.models import Alert, AlertStatus
from apps.incidents.models import Incident, IncidentStatus
from apps.monitoring.models import AuthStatus, EventType, LoginEvent, RiskLevel

COLORS = {
    "success": "#34d399",
    "failure": "#f87171",
    "suspicious": "#fb923c",
    "critical": "#f43f5e",
    "info": "#38bdf8",
    "medium": "#fbbf24",
    "neutral": "#94a3b8",
}

REPORTS = {
    "daily": {
        "title": "Daily Login Report",
        "description": "Authentication activity for a single day.",
        "days": 1,
        "group": "Login activity",
    },
    "weekly": {
        "title": "Weekly Login Report",
        "description": "Seven day authentication summary and trends.",
        "days": 7,
        "group": "Login activity",
    },
    "monthly": {
        "title": "Monthly Login Report",
        "description": "Thirty day authentication summary and trends.",
        "days": 30,
        "group": "Login activity",
    },
    "failed": {
        "title": "Failed Login Report",
        "description": "Failed authentication attempts with source and target context.",
        "days": 30,
        "group": "Authentication",
    },
    "suspicious": {
        "title": "Suspicious Activity Report",
        "description": "High and critical risk authentication events.",
        "days": 30,
        "group": "Threat detection",
    },
    "bruteforce": {
        "title": "Brute-Force Detection Report",
        "description": "Alerts produced by brute-force and spraying rules.",
        "days": 30,
        "group": "Threat detection",
    },
    "ip": {
        "title": "IP Activity Report",
        "description": "Source IP activity volumes and outcomes.",
        "days": 30,
        "group": "Network",
    },
    "incident": {
        "title": "Incident Summary",
        "description": "Incidents opened and their status.",
        "days": 90,
        "group": "Response",
    },
    "alert": {
        "title": "Alert Summary",
        "description": "Security alert volume, severity and status.",
        "days": 30,
        "group": "Response",
    },
}

BRUTE_FORCE_TYPES = [
    "BRUTE_FORCE_IP",
    "BRUTE_FORCE_USER",
    "MULTI_ACCOUNT_IP",
    "PASSWORD_SPRAY",
    "SUCCESS_AFTER_FAILURES",
    "RAPID_ATTEMPTS",
]


def default_range(slug: str):
    today = timezone.localdate()
    days = REPORTS.get(slug, {}).get("days", 30)
    if days <= 1:
        return today, today
    return today - timedelta(days=days - 1), today


def parse_range(slug: str, start_raw: str, end_raw: str):
    start_default, end_default = default_range(slug)
    start = parse_date(start_raw) if start_raw else None
    end = parse_date(end_raw) if end_raw else None
    if not start and not end:
        return start_default, end_default
    start = start or end_default
    end = end or start_default
    if start > end:
        start, end = end, start
    if (end - start).days > 366:
        start = end - timedelta(days=366)
    return start, end


def _aware_start(day):
    return timezone.make_aware(
        datetime.combine(day, datetime.min.time()), timezone.get_current_timezone()
    )


def _aware_end_exclusive(day):
    return _aware_start(day + timedelta(days=1))


def _range_qs(start, end):
    return LoginEvent.objects.filter(
        timestamp__gte=_aware_start(start), timestamp__lt=_aware_end_exclusive(end)
    )


def _daily_counts(events):
    rows = (
        events.annotate(day=TruncDate("timestamp"))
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
    return success, failed


def _day_labels(start, end):
    days = []
    cursor = start
    while cursor <= end:
        days.append(cursor)
        cursor += timedelta(days=1)
    return days


def _base_report(slug):
    meta = REPORTS[slug]
    return {
        "slug": slug,
        "title": meta["title"],
        "description": meta["description"],
        "summary": [],
        "columns": [],
        "rows": [],
        "chart": {"type": "bar", "labels": [], "datasets": []},
        "notes": [],
    }


def _event_summary(events):
    return [
        {"label": "Total attempts", "value": events.count()},
        {
            "label": "Successful",
            "value": events.filter(status=AuthStatus.SUCCESS).count(),
        },
        {"label": "Failed", "value": events.filter(status=AuthStatus.FAILURE).count()},
        {
            "label": "Suspicious (high/critical)",
            "value": events.filter(
                risk_level__in=[RiskLevel.HIGH, RiskLevel.CRITICAL]
            ).count(),
        },
        {
            "label": "Unique IPs",
            "value": events.exclude(ip_address__isnull=True)
            .values("ip_address")
            .distinct()
            .count(),
        },
        {"label": "Simulated events", "value": events.filter(is_simulated=True).count()},
    ]


def _login_report(slug, start, end):
    report = _base_report(slug)
    events = _range_qs(start, end)
    report["summary"] = _event_summary(events)
    success, failed = _daily_counts(events)
    labels = _day_labels(start, end)
    report["columns"] = ["Date", "Successful", "Failed", "Total", "Suspicious"]
    for day in labels:
        day_events = events.filter(timestamp__date=day)
        report["rows"].append(
            [
                day.isoformat(),
                success.get(day, 0),
                failed.get(day, 0),
                success.get(day, 0) + failed.get(day, 0),
                day_events.filter(
                    risk_level__in=[RiskLevel.HIGH, RiskLevel.CRITICAL]
                ).count(),
            ]
        )
    report["chart"] = {
        "type": "line",
        "labels": [day.strftime("%b %d") for day in labels],
        "datasets": [
            {
                "label": "Successful",
                "data": [success.get(day, 0) for day in labels],
                "color": COLORS["success"],
            },
            {
                "label": "Failed",
                "data": [failed.get(day, 0) for day in labels],
                "color": COLORS["failure"],
            },
        ],
    }
    report["notes"].append(
        "Simulated events are included and labelled; filter the activity page to exclude them."
    )
    return report


def _failed_report(start, end):
    report = _base_report("failed")
    events = _range_qs(start, end).filter(status=AuthStatus.FAILURE)
    report["summary"] = _event_summary(_range_qs(start, end))
    report["columns"] = ["Timestamp", "Username", "IP", "Source", "Reason", "Risk"]
    for event in events.order_by("-timestamp")[:1000]:
        report["rows"].append(
            [
                timezone.localtime(event.timestamp).strftime("%Y-%m-%d %H:%M:%S"),
                event.username,
                event.ip_address or "—",
                event.source_label,
                event.failure_reason or "—",
                event.get_risk_level_display(),
            ]
        )
    top_users = list(
        events.exclude(username__in=["", "unknown"])
        .values("username")
        .annotate(total=Count("id"))
        .order_by("-total")[:10]
    )
    report["chart"] = {
        "type": "bar",
        "labels": [row["username"] for row in top_users],
        "datasets": [
            {
                "label": "Failed attempts",
                "data": [row["total"] for row in top_users],
                "color": COLORS["failure"],
            }
        ],
    }
    report["notes"].append(f"{events.count()} failed attempt(s) in the selected period.")
    return report


def _suspicious_report(start, end):
    report = _base_report("suspicious")
    events = _range_qs(start, end).filter(
        risk_level__in=[RiskLevel.HIGH, RiskLevel.CRITICAL]
    )
    report["summary"] = _event_summary(_range_qs(start, end))
    report["columns"] = [
        "Timestamp",
        "Username",
        "IP",
        "Risk",
        "Score",
        "Reasons",
    ]
    for event in events.order_by("-risk_score", "-timestamp")[:1000]:
        report["rows"].append(
            [
                timezone.localtime(event.timestamp).strftime("%Y-%m-%d %H:%M:%S"),
                event.username,
                event.ip_address or "—",
                event.get_risk_level_display(),
                event.risk_score,
                "; ".join(event.risk_reasons[:3]) if event.risk_reasons else "—",
            ]
        )
    counts = Counter(event.risk_level for event in events[:5000])
    report["chart"] = {
        "type": "doughnut",
        "labels": ["High", "Critical"],
        "datasets": [
            {
                "label": "Suspicious events",
                "data": [counts.get(RiskLevel.HIGH, 0), counts.get(RiskLevel.CRITICAL, 0)],
                "colors": [COLORS["suspicious"], COLORS["critical"]],
            }
        ],
    }
    report["notes"].append(
        "Risk scoring combines failures, new IPs, off-hours activity, watchlists and "
        "country changes; see each event for its reasons."
    )
    return report


def _bruteforce_report(start, end):
    report = _base_report("bruteforce")
    alerts = Alert.objects.filter(
        last_detected__gte=_aware_start(start),
        last_detected__lt=_aware_end_exclusive(end),
        detection_type__in=BRUTE_FORCE_TYPES,
    ).select_related("rule")
    report["summary"] = [
        {"label": "Brute-force alerts", "value": alerts.count()},
        {
            "label": "Critical",
            "value": alerts.filter(severity=RiskLevel.CRITICAL).count(),
        },
        {"label": "High", "value": alerts.filter(severity=RiskLevel.HIGH).count()},
        {
            "label": "Unique source IPs",
            "value": alerts.exclude(source_ip__isnull=True)
            .values("source_ip")
            .distinct()
            .count(),
        },
        {"label": "Related events", "value": sum(a.event_count for a in alerts)},
    ]
    report["columns"] = [
        "Alert",
        "Detection",
        "Source IP",
        "Username",
        "Severity",
        "Status",
        "Events",
        "Last seen",
    ]
    for alert in alerts.order_by("-last_detected")[:1000]:
        report["rows"].append(
            [
                alert.alert_id,
                alert.rule.name if alert.rule else alert.detection_type,
                alert.source_ip or "—",
                alert.username or "—",
                alert.get_severity_display(),
                alert.get_status_display(),
                alert.event_count,
                timezone.localtime(alert.last_detected).strftime("%Y-%m-%d %H:%M"),
            ]
        )
    severity = Counter(alerts.values_list("severity", flat=True))
    report["chart"] = {
        "type": "doughnut",
        "labels": ["Critical", "High", "Medium", "Low"],
        "datasets": [
            {
                "label": "Alerts",
                "data": [
                    severity.get(RiskLevel.CRITICAL, 0),
                    severity.get(RiskLevel.HIGH, 0),
                    severity.get(RiskLevel.MEDIUM, 0),
                    severity.get(RiskLevel.LOW, 0),
                ],
                "colors": [
                    COLORS["critical"],
                    COLORS["suspicious"],
                    COLORS["medium"],
                    COLORS["info"],
                ],
            }
        ],
    }
    return report


def _ip_report(start, end):
    report = _base_report("ip")
    events = _range_qs(start, end)
    rows = list(
        events.exclude(ip_address__isnull=True)
        .values("ip_address")
        .annotate(
            total=Count("id"),
            failures=Count("id", filter=models_q(status=AuthStatus.FAILURE)),
            successes=Count("id", filter=models_q(status=AuthStatus.SUCCESS)),
        )
        .order_by("-total")[:1000]
    )
    report["summary"] = [
        {"label": "Unique source IPs", "value": len(rows)},
        {"label": "Total events", "value": events.count()},
        {
            "label": "IPs with failures",
            "value": len([row for row in rows if row["failures"]]),
        },
        {
            "label": "Top source",
            "value": rows[0]["ip_address"] if rows else "—",
        },
    ]
    report["columns"] = ["IP address", "Events", "Successes", "Failures", "Failure ratio"]
    for row in rows:
        ratio = f"{(row['failures'] / row['total'] * 100):.0f}%" if row["total"] else "0%"
        report["rows"].append(
            [row["ip_address"], row["total"], row["successes"], row["failures"], ratio]
        )
    report["chart"] = {
        "type": "bar",
        "labels": [row["ip_address"] for row in rows[:10]],
        "datasets": [
            {
                "label": "Events",
                "data": [row["total"] for row in rows[:10]],
                "color": COLORS["info"],
            }
        ],
    }
    return report


def models_q(**kwargs):
    from django.db.models import Q

    return Q(**kwargs)


def _incident_report(start, end):
    report = _base_report("incident")
    incidents = Incident.objects.filter(
        created_at__gte=_aware_start(start), created_at__lt=_aware_end_exclusive(end)
    ).select_related("assigned_to")
    status_counts = Counter(incidents.values_list("status", flat=True))
    report["summary"] = [
        {"label": "Incidents", "value": incidents.count()},
        {
            "label": "Open",
            "value": sum(
                status_counts.get(status, 0)
                for status in [
                    IncidentStatus.OPEN,
                    IncidentStatus.IN_PROGRESS,
                    IncidentStatus.CONTAINED,
                ]
            ),
        },
        {
            "label": "Resolved / closed",
            "value": status_counts.get(IncidentStatus.RESOLVED, 0)
            + status_counts.get(IncidentStatus.CLOSED, 0),
        },
        {
            "label": "Critical severity",
            "value": incidents.filter(severity=RiskLevel.CRITICAL).count(),
        },
    ]
    report["columns"] = [
        "Incident",
        "Title",
        "Severity",
        "Status",
        "Assigned to",
        "Created",
    ]
    for incident in incidents.order_by("-created_at")[:1000]:
        report["rows"].append(
            [
                incident.incident_id,
                incident.title,
                incident.get_severity_display(),
                incident.get_status_display(),
                incident.assigned_to.username if incident.assigned_to else "Unassigned",
                timezone.localtime(incident.created_at).strftime("%Y-%m-%d %H:%M"),
            ]
        )
    report["chart"] = {
        "type": "doughnut",
        "labels": [label for _, label in IncidentStatus.choices],
        "datasets": [
            {
                "label": "Incidents",
                "data": [status_counts.get(value, 0) for value, _ in IncidentStatus.choices],
                "colors": ["#f87171", "#fbbf24", "#38bdf8", "#34d399", "#94a3b8"],
            }
        ],
    }
    return report


def _alert_report(start, end):
    report = _base_report("alert")
    alerts = Alert.objects.filter(
        last_detected__gte=_aware_start(start), last_detected__lt=_aware_end_exclusive(end)
    ).select_related("rule")
    severity_counts = Counter(alerts.values_list("severity", flat=True))
    status_counts = Counter(alerts.values_list("status", flat=True))
    report["summary"] = [
        {"label": "Alerts", "value": alerts.count()},
        {"label": "Critical", "value": severity_counts.get(RiskLevel.CRITICAL, 0)},
        {"label": "High", "value": severity_counts.get(RiskLevel.HIGH, 0)},
        {
            "label": "Resolved / false positive",
            "value": status_counts.get(AlertStatus.RESOLVED, 0)
            + status_counts.get(AlertStatus.FALSE_POSITIVE, 0),
        },
        {
            "label": "New / investigating",
            "value": status_counts.get(AlertStatus.NEW, 0)
            + status_counts.get(AlertStatus.ACKNOWLEDGED, 0)
            + status_counts.get(AlertStatus.INVESTIGATING, 0),
        },
    ]
    report["columns"] = [
        "Alert",
        "Title",
        "Severity",
        "Status",
        "Source IP",
        "Username",
        "Events",
        "Last detected",
    ]
    for alert in alerts.order_by("-last_detected")[:1000]:
        report["rows"].append(
            [
                alert.alert_id,
                alert.title,
                alert.get_severity_display(),
                alert.get_status_display(),
                alert.source_ip or "—",
                alert.username or "—",
                alert.event_count,
                timezone.localtime(alert.last_detected).strftime("%Y-%m-%d %H:%M"),
            ]
        )
    report["chart"] = {
        "type": "doughnut",
        "labels": ["Critical", "High", "Medium", "Low"],
        "datasets": [
            {
                "label": "Alerts",
                "data": [
                    severity_counts.get(RiskLevel.CRITICAL, 0),
                    severity_counts.get(RiskLevel.HIGH, 0),
                    severity_counts.get(RiskLevel.MEDIUM, 0),
                    severity_counts.get(RiskLevel.LOW, 0),
                ],
                "colors": [
                    COLORS["critical"],
                    COLORS["suspicious"],
                    COLORS["medium"],
                    COLORS["info"],
                ],
            }
        ],
    }
    return report


def build_report(slug: str, start=None, end=None):
    if slug not in REPORTS:
        raise ValueError("Unknown report type")
    if not start or not end:
        start, end = default_range(slug)
    if start > end:
        start, end = end, start

    if slug in {"daily", "weekly", "monthly"}:
        report = _login_report(slug, start, end)
    elif slug == "failed":
        report = _failed_report(start, end)
    elif slug == "suspicious":
        report = _suspicious_report(start, end)
    elif slug == "bruteforce":
        report = _bruteforce_report(start, end)
    elif slug == "ip":
        report = _ip_report(start, end)
    elif slug == "incident":
        report = _incident_report(start, end)
    else:
        report = _alert_report(start, end)

    report["start"] = start
    report["end"] = end
    report["period_label"] = (
        start.strftime("%d %b %Y")
        if start == end
        else f"{start.strftime('%d %b %Y')} – {end.strftime('%d %b %Y')}"
    )
    report["generated_at"] = timezone.localtime()
    report["preview_rows"] = report["rows"][:100]
    report["row_count"] = len(report["rows"])
    return report


def export_rows(report):
    return [report["columns"]] + [
        [str(cell) for cell in row] for row in report["rows"]
    ]
