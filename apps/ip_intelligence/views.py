import ipaddress

from django.contrib import messages
from django.core.paginator import Paginator
from django.db.models import Count, Max, Q
from django.http import Http404
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from apps.accounts.models import Role
from apps.accounts.permissions import role_required
from apps.alerts.models import Alert
from apps.audit.models import AuditAction
from apps.audit.services import log_audit
from apps.monitoring.models import AuthStatus, LoginEvent, RiskLevel
from apps.utils import is_public_ip, normalize_ip

from .forms import BlockForm, WatchForm
from .models import IPBlocklist, IPIntelligence, IPWatchlist
from .services import clear_ip_cache, is_ip_blocked, is_ip_watched, lookup_ip


def _validate_ip_or_404(ip: str) -> str:
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise Http404("Invalid IP address")
    return str(ipaddress.ip_address(ip))


@role_required(Role.ADMIN, Role.ANALYST, Role.VIEWER)
def ip_list(request):
    qs = (
        LoginEvent.objects.exclude(ip_address__isnull=True)
        .values("ip_address")
        .annotate(
            event_count=Count("id"),
            failures=Count("id", filter=Q(status=AuthStatus.FAILURE)),
            suspicious=Count(
                "id",
                filter=Q(risk_level__in=[RiskLevel.HIGH, RiskLevel.CRITICAL]),
            ),
            last_seen=Max("timestamp"),
        )
        .order_by("-event_count")
    )
    q = (request.GET.get("q") or "").strip()
    if q:
        qs = qs.filter(ip_address__icontains=q)
    scope = request.GET.get("scope") or ""
    if scope == "public":
        qs = qs.filter(ip_address__regex=r"^[0-9a-fA-F:.]+$")
    paginator = Paginator(qs, 25)
    rows = list(paginator.get_page(request.GET.get("page")))
    intel_map = {
        item.ip: item
        for item in IPIntelligence.objects.filter(
            ip__in=[row["ip_address"] for row in rows]
        )
    }
    watch_set = set(
        IPWatchlist.objects.filter(
            is_active=True, ip__in=[row["ip_address"] for row in rows]
        ).values_list("ip", flat=True)
    )
    block_set = set(
        IPBlocklist.objects.filter(
            is_active=True, ip__in=[row["ip_address"] for row in rows]
        ).values_list("ip", flat=True)
    )
    for row in rows:
        row["intel"] = intel_map.get(row["ip_address"])
        row["watched"] = row["ip_address"] in watch_set
        row["blocked"] = row["ip_address"] in block_set
        row["public"] = is_public_ip(row["ip_address"])
    counts = {
        "unique_ips": LoginEvent.objects.exclude(ip_address__isnull=True)
        .values("ip_address")
        .distinct()
        .count(),
        "watchlist": IPWatchlist.objects.filter(is_active=True).count(),
        "blocklist": IPBlocklist.objects.filter(is_active=True).count(),
        "intel": IPIntelligence.objects.filter(success=True).count(),
    }
    return render(
        request,
        "ip_intelligence/list.html",
        {
            "page_obj": paginator.get_page(request.GET.get("page")),
            "rows": rows,
            "q": q,
            "scope": scope,
            "counts": counts,
            "active_nav": "ip_intel",
            "page_title": "IP Intelligence",
        },
    )


@role_required(Role.ADMIN, Role.ANALYST, Role.VIEWER)
def ip_detail(request, ip):
    ip = _validate_ip_or_404(ip)
    events_qs = LoginEvent.objects.filter(ip_address=ip).select_related("log_source")
    paginator = Paginator(events_qs, 20)
    page = paginator.get_page(request.GET.get("page"))
    intel = IPIntelligence.objects.filter(ip=ip).first()
    alerts = Alert.objects.filter(source_ip=ip).order_by("-last_detected")[:15]
    watch_entry = IPWatchlist.objects.filter(ip=ip, is_active=True).first()
    block_entry = IPBlocklist.objects.filter(ip=ip, is_active=True).first()
    stats = {
        "events": events_qs.count(),
        "failures": events_qs.filter(status=AuthStatus.FAILURE).count(),
        "successes": events_qs.filter(status=AuthStatus.SUCCESS).count(),
        "alerts": Alert.objects.filter(source_ip=ip).count(),
        "accounts": events_qs.values("username").distinct().count(),
    }
    return render(
        request,
        "ip_intelligence/detail.html",
        {
            "ip": ip,
            "intel": intel,
            "page_obj": page,
            "alerts": alerts,
            "stats": stats,
            "watch_entry": watch_entry,
            "block_entry": block_entry,
            "watch_form": WatchForm(),
            "block_form": BlockForm(),
            "is_public": is_public_ip(ip),
            "watched": is_ip_watched(ip),
            "blocked": is_ip_blocked(ip),
            "active_nav": "ip_intel",
            "page_title": f"IP {ip}",
        },
    )


@role_required(Role.ADMIN, Role.ANALYST)
@require_POST
def ip_lookup_view(request, ip):
    ip = _validate_ip_or_404(ip)
    try:
        intel = lookup_ip(ip, force=True)
    except Exception as exc:
        messages.error(request, f"Lookup failed: {exc}")
        return redirect("ip_intelligence:detail", ip=ip)
    if intel.success:
        messages.success(request, f"Intelligence refreshed for {ip}.")
    else:
        messages.warning(request, f"Intelligence unavailable for {ip}: {intel.note}")
    log_audit(
        actor=request.user,
        action=AuditAction.IP_LOOKUP,
        description=f"IP intelligence lookup for {ip}.",
        request=request,
        target_type="IP",
        target_id=ip,
        metadata={"success": intel.success, "source": intel.source},
    )
    return redirect("ip_intelligence:detail", ip=ip)


@role_required(Role.ADMIN, Role.ANALYST)
@require_POST
def watch_add(request, ip=None):
    form = WatchForm(request.POST)
    target = ip or request.POST.get("ip")
    if not form.is_valid() or not target or not normalize_ip(target):
        messages.error(request, "Provide a valid IP address and form details.")
        return _watch_redirect(request, target)
    target = normalize_ip(target)
    entry, created = IPWatchlist.objects.update_or_create(
        ip=target,
        defaults={
            "description": form.cleaned_data.get("description", ""),
            "reason": form.cleaned_data.get("reason", ""),
            "expires_at": form.cleaned_data.get("expires_at"),
            "is_active": True,
            "added_by": request.user,
        },
    )
    clear_ip_cache(target)
    log_audit(
        actor=request.user,
        action=AuditAction.WATCHLIST_ADD,
        description=f"IP {target} {'added to' if created else 'updated on'} the watchlist.",
        request=request,
        target_type="IPWatchlist",
        target_id=entry.pk,
        metadata={"ip": target},
    )
    messages.success(request, f"{target} is now on the watchlist.")
    return _watch_redirect(request, target)


@role_required(Role.ADMIN, Role.ANALYST)
@require_POST
def watch_remove(request, ip):
    ip = _validate_ip_or_404(ip)
    entry = IPWatchlist.objects.filter(ip=ip).first()
    if entry:
        entry.is_active = False
        entry.save(update_fields=["is_active", "updated_at"])
        clear_ip_cache(ip)
        log_audit(
            actor=request.user,
            action=AuditAction.WATCHLIST_REMOVE,
            description=f"IP {ip} removed from the watchlist.",
            request=request,
            target_type="IPWatchlist",
            target_id=entry.pk,
            metadata={"ip": ip},
        )
        messages.success(request, f"{ip} removed from the watchlist.")
    return _watch_redirect(request, ip)


@role_required(Role.ADMIN, Role.ANALYST)
@require_POST
def block_add(request, ip=None):
    form = BlockForm(request.POST)
    target = ip or request.POST.get("ip")
    if not form.is_valid() or not target or not normalize_ip(target):
        messages.error(request, "Provide a valid IP address and a reason.")
        return _watch_redirect(request, target)
    target = normalize_ip(target)
    entry, created = IPBlocklist.objects.update_or_create(
        ip=target,
        defaults={
            "reason": form.cleaned_data.get("reason", ""),
            "expires_at": form.cleaned_data.get("expires_at"),
            "is_active": True,
            "added_by": request.user,
            "unblocked_at": None,
            "unblocked_by": None,
        },
    )
    clear_ip_cache(target)
    log_audit(
        actor=request.user,
        action=AuditAction.BLOCKLIST_ADD,
        description=f"IP {target} blocked at the application level.",
        request=request,
        target_type="IPBlocklist",
        target_id=entry.pk,
        metadata={"ip": target, "expires_at": str(entry.expires_at or "never")},
    )
    messages.success(
        request,
        f"{target} is blocked at the application level. No firewall rules were changed.",
    )
    return _watch_redirect(request, target)


@role_required(Role.ADMIN, Role.ANALYST)
@require_POST
def block_remove(request, ip):
    ip = _validate_ip_or_404(ip)
    entry = IPBlocklist.objects.filter(ip=ip).first()
    if entry:
        entry.is_active = False
        entry.unblocked_at = timezone.now()
        entry.unblocked_by = request.user
        entry.save(update_fields=["is_active", "unblocked_at", "unblocked_by"])
        clear_ip_cache(ip)
        log_audit(
            actor=request.user,
            action=AuditAction.BLOCKLIST_REMOVE,
            description=f"IP {ip} unblocked.",
            request=request,
            target_type="IPBlocklist",
            target_id=entry.pk,
            metadata={"ip": ip},
        )
        messages.success(request, f"{ip} unblocked.")
    return _watch_redirect(request, ip)


def _watch_redirect(request, ip):
    if ip and normalize_ip(ip):
        return redirect("ip_intelligence:detail", ip=normalize_ip(ip))
    return redirect("ip_intelligence:list")


@role_required(Role.ADMIN, Role.ANALYST, Role.VIEWER)
def watchlist_page(request):
    entries = IPWatchlist.objects.filter(is_active=True).select_related("added_by")
    for entry in entries:
        entry.event_count = LoginEvent.objects.filter(ip_address=entry.ip).count()
    return render(
        request,
        "ip_intelligence/watchlist.html",
        {
            "entries": entries,
            "form": WatchForm(),
            "active_nav": "watchlist",
            "page_title": "IP Watchlist",
        },
    )


@role_required(Role.ADMIN, Role.ANALYST, Role.VIEWER)
def blocklist_page(request):
    entries = IPBlocklist.objects.filter(is_active=True).select_related("added_by")
    inactive = IPBlocklist.objects.filter(is_active=False).select_related(
        "added_by", "unblocked_by"
    )[:10]
    return render(
        request,
        "ip_intelligence/blocklist.html",
        {
            "entries": entries,
            "inactive": inactive,
            "form": BlockForm(),
            "active_nav": "blocklist",
            "page_title": "IP Blocklist",
        },
    )
