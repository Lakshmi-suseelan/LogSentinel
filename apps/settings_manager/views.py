from django.contrib import messages
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone

from apps.accounts.models import Role
from apps.accounts.permissions import role_required
from apps.audit.models import AuditAction
from apps.audit.services import log_audit
from apps.detection.forms import DetectionRuleForm
from apps.detection.models import DetectionRule

from .forms import SecuritySettingsForm
from .services import get_security_settings, invalidate_settings_cache


@role_required(Role.ADMIN)
def settings_page(request):
    settings_obj = get_security_settings()
    form = SecuritySettingsForm(request.POST or None, instance=settings_obj)
    if request.method == "POST" and form.is_valid():
        changed = {}
        for field in form.changed_data:
            changed[field] = {
                "old": str(form.initial.get(field, "")),
                "new": str(form.cleaned_data.get(field, "")),
            }
        obj = form.save(commit=False)
        obj.updated_by = request.user
        obj.save()
        invalidate_settings_cache()
        log_audit(
            actor=request.user,
            action=AuditAction.SETTINGS_UPDATED,
            description="Security settings updated: " + ", ".join(form.changed_data or ["no changes"]),
            request=request,
            target_type="SecuritySettings",
            target_id=obj.pk,
            metadata={"changes": changed},
        )
        messages.success(request, "Security settings saved.")
        return redirect("settings_manager:settings")

    rules = DetectionRule.objects.all().order_by("sort_order", "name")
    return render(
        request,
        "settings/settings.html",
        {
            "form": form,
            "rules": rules,
            "active_nav": "settings",
            "page_title": "System Settings",
        },
    )


@role_required(Role.ADMIN)
def rule_edit(request, pk):
    rule = get_object_or_404(DetectionRule, pk=pk)
    form = DetectionRuleForm(request.POST or None, instance=rule)
    if request.method == "POST" and form.is_valid():
        changed = {}
        for field in form.changed_data:
            changed[field] = {
                "old": str(form.initial.get(field, "")),
                "new": str(form.cleaned_data.get(field, "")),
            }
        updated = form.save(commit=False)
        updated.updated_by = request.user
        updated.save()
        log_audit(
            actor=request.user,
            action=AuditAction.RULE_UPDATED,
            description=(
                f"Detection rule '{rule.name}' updated: "
                + ", ".join(form.changed_data or ["no changes"])
            ),
            request=request,
            target_type="DetectionRule",
            target_id=rule.pk,
            metadata={"changes": changed},
        )
        messages.success(request, f"Rule '{rule.name}' updated.")
        return redirect("settings_manager:settings")
    return render(
        request,
        "settings/rule_form.html",
        {
            "form": form,
            "rule": rule,
            "active_nav": "settings",
            "page_title": f"Edit rule — {rule.name}",
        },
    )
