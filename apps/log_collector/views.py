import json
import logging

from django.conf import settings
from django.contrib import messages
from django.core.cache import cache
from django.core.paginator import Paginator
from django.db.models import Count, Max
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from apps.accounts.models import Role
from apps.accounts.permissions import role_required
from apps.audit.models import AuditAction
from apps.audit.services import log_audit
from apps.utils import get_client_ip

from .forms import LogSourceForm, SampleUploadForm
from .models import LogSource, SourceHealth, SourceType
from .services import (
    import_log_text,
    ingest_remote_lines,
    read_auth_log,
)

logger = logging.getLogger(__name__)


@role_required(Role.ADMIN, Role.ANALYST, Role.VIEWER)
def source_list(request):
    sources = LogSource.objects.annotate(
        event_count=Count("events"), latest_event=Max("events__timestamp")
    ).order_by("name")
    stats = {
        "total": sources.count(),
        "active": sources.filter(is_active=True).count(),
        "healthy": sources.filter(is_active=True, health=SourceHealth.HEALTHY).count(),
        "errors": sources.filter(
            health__in=[
                SourceHealth.PERMISSION_ERROR,
                SourceHealth.MISSING,
                SourceHealth.ERROR,
            ]
        ).count(),
        "events": sum(source.event_count for source in sources),
    }
    return render(
        request,
        "log_collector/sources.html",
        {
            "sources": sources,
            "stats": stats,
            "form": LogSourceForm(),
            "upload_form": SampleUploadForm(),
            "source_types": SourceType.choices,
            "api_url": request.build_absolute_uri("/api/ingest/auth-events/"),
            "active_nav": "sources",
            "page_title": "Log Sources",
        },
    )


@role_required(Role.ADMIN, Role.ANALYST, Role.VIEWER)
def source_detail(request, pk):
    source = get_object_or_404(LogSource, pk=pk)
    events = source.events.select_related("user").order_by("-timestamp")
    paginator = Paginator(events, 25)
    page = paginator.get_page(request.GET.get("page"))
    return render(
        request,
        "log_collector/source_detail.html",
        {
            "source": source,
            "page_obj": page,
            "event_count": events.count(),
            "active_nav": "sources",
            "page_title": source.name,
        },
    )


@role_required(Role.ADMIN)
@require_POST
def source_create(request):
    form = LogSourceForm(request.POST)
    if form.is_valid():
        source = form.save(commit=False)
        source.created_by = request.user
        source.save()
        log_audit(
            actor=request.user,
            action=AuditAction.LOG_SOURCE_CREATED,
            description=f"Log source '{source.name}' created ({source.source_type}).",
            request=request,
            target_type="LogSource",
            target_id=source.pk,
        )
        messages.success(request, f"Log source '{source.name}' created.")
    else:
        messages.error(request, "Could not create log source. " + form.errors.as_text())
    return redirect("log_collector:sources")


@role_required(Role.ADMIN)
@require_POST
def source_toggle(request, pk):
    source = get_object_or_404(LogSource, pk=pk)
    source.is_active = not source.is_active
    source.health = SourceHealth.DISABLED if not source.is_active else SourceHealth.NEVER_COLLECTED
    source.save(update_fields=["is_active", "health", "updated_at"])
    log_audit(
        actor=request.user,
        action=AuditAction.LOG_SOURCE_UPDATED,
        description=f"Log source '{source.name}' {'enabled' if source.is_active else 'disabled'}.",
        request=request,
        target_type="LogSource",
        target_id=source.pk,
    )
    messages.success(
        request, f"Source '{source.name}' {'enabled' if source.is_active else 'disabled'}."
    )
    return redirect("log_collector:sources")


@role_required(Role.ADMIN)
@require_POST
def source_collect(request, pk):
    source = get_object_or_404(LogSource, pk=pk)
    if not source.can_read_locally:
        messages.error(
            request,
            "This source has no local file path. Use the Linux collector API or sample import.",
        )
        return redirect("log_collector:source_detail", pk=source.pk)
    result = read_auth_log(source)
    if result.get("error"):
        messages.error(request, f"Collection failed: {result['error']}")
    else:
        messages.success(
            request,
            f"Collected {result.get('created', 0)} new event(s) from '{source.name}'.",
        )
        log_audit(
            actor=request.user,
            action=AuditAction.LOG_COLLECTED,
            description=(
                f"Incremental collection from '{source.name}': "
                f"{result.get('created', 0)} created, {result.get('duplicates', 0)} duplicate."
            ),
            request=request,
            target_type="LogSource",
            target_id=source.pk,
        )
    return redirect("log_collector:source_detail", pk=source.pk)


@role_required(Role.ADMIN, Role.ANALYST)
@require_POST
def sample_upload(request):
    form = SampleUploadForm(request.POST, request.FILES)
    if not form.is_valid():
        messages.error(request, "Upload failed. " + form.errors.as_text())
        return redirect("log_collector:sources")
    upload = form.cleaned_data["log_file"]
    name = form.cleaned_data.get("source_name") or upload.name
    simulated = form.cleaned_data.get("simulated", True)
    try:
        text = upload.read().decode("utf-8", errors="replace")
    except Exception as exc:
        messages.error(request, f"Could not read the uploaded log: {exc}")
        return redirect("log_collector:sources")
    stats = import_log_text(
        text,
        source_name=f"Sample: {name}" if not name.startswith("Sample:") else name,
        hostname=upload.name,
        is_simulated=simulated,
        user=request.user,
    )
    log_audit(
        actor=request.user,
        action=AuditAction.LOG_IMPORTED,
        description=(
            f"Imported sample log '{upload.name}': {stats['created']} created, "
            f"{stats['duplicates']} duplicate, {stats['unparsed_lines']} unparsed line(s)."
        ),
        request=request,
        target_type="LogSource",
        target_id=stats["source"].pk,
        metadata={"simulated": simulated, "filename": upload.name},
    )
    messages.success(
        request,
        f"Import complete: {stats['created']} new event(s), {stats['duplicates']} duplicate(s), "
        f"{stats['unparsed_lines']} non-auth line(s) ignored.",
    )
    return redirect("log_collector:source_detail", pk=stats["source"].pk)


# ---------------------------------------------------------------------------
# Collector ingestion API (token authenticated, CSRF exempt by design)
# ---------------------------------------------------------------------------
@csrf_exempt
@require_POST
def ingest_api(request):
    expected = settings.SECURITY_INGEST_TOKEN
    if not expected:
        return JsonResponse(
            {"detail": "Ingestion token is not configured on the server."}, status=503
        )
    supplied = request.headers.get("X-Ingest-Token", "")
    if not supplied or not _constant_time_equal(supplied, expected):
        return JsonResponse({"detail": "Invalid ingestion token."}, status=401)

    ip = get_client_ip(request) or "unknown"
    key = f"ingest-rate:{ip}"
    try:
        count = cache.incr(key)
    except ValueError:
        cache.set(key, 1, 60)
        count = 1
    if count > 60:
        return JsonResponse({"detail": "Ingestion rate limit exceeded."}, status=429)

    try:
        payload = json.loads(request.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return JsonResponse({"detail": "Invalid JSON body."}, status=400)

    lines = payload.get("lines") or []
    if not isinstance(lines, list) or not all(isinstance(line, str) for line in lines):
        return JsonResponse({"detail": "lines must be a list of strings."}, status=400)
    if not lines:
        return JsonResponse({"detail": "No lines supplied."}, status=400)

    try:
        stats = ingest_remote_lines(
            lines=lines,
            source_name=(payload.get("source_name") or "Linux Collector")[:120],
            hostname=(payload.get("hostname") or "")[:120],
            max_lines=settings.INGEST_MAX_LINES,
        )
    except PermissionError as exc:
        return JsonResponse({"detail": str(exc)}, status=403)
    except ValueError as exc:
        return JsonResponse({"detail": str(exc)}, status=400)
    except Exception:
        logger.exception("Collector ingestion failed")
        return JsonResponse({"detail": "Server error while ingesting events."}, status=500)

    log_audit(
        actor=None,
        action=AuditAction.INGEST_ACCEPTED,
        description=(
            f"Remote collector batch accepted from {payload.get('hostname') or 'unknown'}: "
            f"{stats['created']} created, {stats['duplicates']} duplicate."
        ),
        ip_address=ip if ip != "unknown" else None,
        target_type="LogSource",
        target_id=payload.get("source_name", ""),
        metadata={"created": stats["created"], "duplicates": stats["duplicates"]},
    )
    return JsonResponse(
        {
            "status": "accepted",
            "created": stats["created"],
            "duplicates": stats["duplicates"],
            "unparsed_lines": stats["unparsed_lines"],
            "received_at": timezone.now().isoformat(),
        }
    )


def _constant_time_equal(left: str, right: str) -> bool:
    import hmac

    return hmac.compare_digest(left.encode(), right.encode())
