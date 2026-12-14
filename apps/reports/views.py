from django.contrib import messages
from django.http import Http404
from django.shortcuts import redirect, render
from django.utils import timezone

from apps.accounts.models import Role
from apps.accounts.permissions import role_required
from apps.audit.models import AuditAction
from apps.audit.services import log_audit

from .exports import report_csv_response, report_pdf_response
from .services import REPORTS, build_report, parse_range


@role_required(Role.ADMIN, Role.ANALYST, Role.VIEWER)
def report_index(request):
    groups = {}
    for slug, meta in REPORTS.items():
        groups.setdefault(meta["group"], []).append({"slug": slug, **meta})
    return render(
        request,
        "reports/index.html",
        {
            "groups": groups,
            "active_nav": "reports",
            "page_title": "Reports & Analytics",
        },
    )


@role_required(Role.ADMIN, Role.ANALYST, Role.VIEWER)
def report_detail(request, slug):
    if slug not in REPORTS:
        raise Http404("Unknown report")
    start, end = parse_range(
        slug, request.GET.get("start", ""), request.GET.get("end", "")
    )
    report = build_report(slug, start, end)
    export = request.GET.get("export", "")
    if export in {"csv", "pdf"}:
        log_audit(
            actor=request.user,
            action=AuditAction.REPORT_EXPORTED,
            description=(
                f"Exported {report['title']} ({report['period_label']}) as {export.upper()}."
            ),
            request=request,
            target_type="Report",
            target_id=slug,
            metadata={"format": export, "rows": report["row_count"]},
        )
        return (
            report_csv_response(report)
            if export == "csv"
            else report_pdf_response(report)
        )

    return render(
        request,
        "reports/report.html",
        {
            "report": report,
            "report_types": REPORTS,
            "active_nav": "reports",
            "page_title": report["title"],
            "start": start,
            "end": end,
            "max_date": timezone.localdate(),
        },
    )
