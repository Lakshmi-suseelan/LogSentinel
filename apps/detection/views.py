from django.contrib import messages
from django.core.cache import cache
from django.db.models import Count
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from apps.accounts.models import Role
from apps.accounts.permissions import role_required
from apps.alerts.models import Alert
from apps.audit.models import AuditAction
from apps.audit.services import log_audit

from .models import DetectionRule
from .services import run_detection


@role_required(Role.ADMIN, Role.ANALYST, Role.VIEWER)
def rule_list(request):
    rules = DetectionRule.objects.annotate(alert_count=Count("alerts")).order_by(
        "sort_order", "name"
    )
    recent_alerts = Alert.objects.select_related("rule").order_by("-last_detected")[:8]
    last_run = cache.get("detection:last_run")
    enabled_count = rules.filter(enabled=True).count()
    return render(
        request,
        "detection/rules.html",
        {
            "rules": rules,
            "recent_alerts": recent_alerts,
            "last_run": last_run,
            "enabled_count": enabled_count,
            "active_nav": "detection",
            "page_title": "Threat Detection",
        },
    )


@role_required(Role.ADMIN, Role.ANALYST)
@require_POST
def run_scan(request):
    result = run_detection()
    cache.set(
        "detection:last_run",
        {
            **result,
            "time": timezone.localtime().strftime("%Y-%m-%d %H:%M:%S"),
            "by": request.user.username,
        },
        86400,
    )
    log_audit(
        actor=request.user,
        action=AuditAction.DETECTION_RUN,
        description=(
            f"Manual detection scan: {result.get('alerts_created', 0)} new alert(s), "
            f"{result.get('alerts_updated', 0)} updated, {result.get('rules_run', 0)} rules."
        ),
        request=request,
    )
    messages.success(
        request,
        f"Detection scan completed — {result.get('alerts_created', 0)} new alert(s), "
        f"{result.get('alerts_updated', 0)} alert(s) refreshed.",
    )
    return redirect("detection:rules")
