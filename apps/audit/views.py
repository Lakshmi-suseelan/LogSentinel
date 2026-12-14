from datetime import datetime, timedelta

from django.core.paginator import Paginator
from django.db.models import Q
from django.shortcuts import render
from django.utils import timezone
from django.utils.dateparse import parse_date

from apps.accounts.models import Role
from apps.accounts.permissions import role_required

from .models import AuditAction, AuditLog


@role_required(Role.ADMIN)
def audit_list(request):
    qs = AuditLog.objects.select_related("actor").order_by("-created_at")
    q = (request.GET.get("q") or "").strip()
    if q:
        qs = qs.filter(
            Q(actor_username__icontains=q)
            | Q(action__icontains=q)
            | Q(description__icontains=q)
            | Q(target_id__icontains=q)
        )
    action = request.GET.get("action") or ""
    if action in AuditAction.values:
        qs = qs.filter(action=action)
    start = parse_date(request.GET.get("start") or "")
    end = parse_date(request.GET.get("end") or "")
    if start:
        qs = qs.filter(
            created_at__gte=timezone.make_aware(
                datetime.combine(start, datetime.min.time()),
                timezone.get_current_timezone(),
            )
        )
    if end:
        qs = qs.filter(
            created_at__lt=timezone.make_aware(
                datetime.combine(end + timedelta(days=1), datetime.min.time()),
                timezone.get_current_timezone(),
            )
        )

    paginator = Paginator(qs, 30)
    page = paginator.get_page(request.GET.get("page"))
    return render(
        request,
        "audit/list.html",
        {
            "page_obj": page,
            "total_count": qs.count(),
            "actions": AuditAction.choices,
            "filters": {
                "q": q,
                "action": action,
                "start": request.GET.get("start", ""),
                "end": request.GET.get("end", ""),
            },
            "active_nav": "audit",
            "page_title": "Audit Logs",
        },
    )
