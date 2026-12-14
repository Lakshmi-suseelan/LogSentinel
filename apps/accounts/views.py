from django.contrib import messages
from django.contrib.auth import update_session_auth_hash
from django.contrib.auth.decorators import login_required
from django.contrib.auth.views import (
    LoginView,
    LogoutView,
    PasswordResetCompleteView,
    PasswordResetConfirmView,
    PasswordResetDoneView,
    PasswordResetView,
)
from django.core.exceptions import PermissionDenied
from django.db.models import Q
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse_lazy
from django.utils import timezone
from django.views.decorators.http import require_POST

from apps.audit.models import AuditAction
from apps.audit.services import log_audit
from apps.utils import get_client_ip

from .forms import (
    AdminUserCreateForm,
    AdminUserEditForm,
    ProfileForm,
    StyledAuthenticationForm,
    StyledPasswordChangeForm,
    StyledSetPasswordForm,
)
from .models import Role, User
from .permissions import admin_required

MAX_LOGIN_ATTEMPTS_MESSAGE = (
    "Too many login attempts from this address. Please wait a few minutes and try again."
)


class ThrottledLoginView(LoginView):
    template_name = "authentication/login.html"
    authentication_form = StyledAuthenticationForm
    redirect_authenticated_user = True

    def post(self, request, *args, **kwargs):
        from .ratelimit import is_rate_limited, register_attempt, reset_attempts

        ip = get_client_ip(request) or "unknown"
        limited, _remaining = is_rate_limited("login", ip)
        if limited:
            messages.error(request, MAX_LOGIN_ATTEMPTS_MESSAGE)
            return render(
                request,
                self.template_name,
                self.get_context_data(form=self.get_form()),
                status=429,
            )
        response = super().post(request, *args, **kwargs)
        if request.user.is_authenticated:
            reset_attempts("login", ip)
        else:
            register_attempt("login", ip)
        return response

    def form_valid(self, form):
        messages.success(self.request, f"Welcome back, {form.get_user().username}.")
        return super().form_valid(form)


class AppLogoutView(LogoutView):
    next_page = reverse_lazy("accounts:login")
    http_method_names = ["post", "options"]


class AppPasswordChangeView(LoginView):
    pass


@login_required
def profile(request):
    user = request.user
    form = ProfileForm(request.POST or None, instance=user)
    if request.method == "POST" and form.is_valid():
        form.save()
        log_audit(
            actor=user,
            action=AuditAction.PROFILE_UPDATED,
            description="User updated their profile details.",
            request=request,
            target_type="User",
            target_id=user.pk,
        )
        messages.success(request, "Profile updated.")
        return redirect("accounts:profile")

    from apps.monitoring.models import LoginEvent

    recent = LoginEvent.objects.filter(username__iexact=user.username)[:8]
    return render(
        request,
        "accounts/profile.html",
        {"form": form, "recent_events": recent, "active_nav": "profile"},
    )


@login_required
def password_change(request):
    from django.contrib.auth.views import PasswordChangeView

    return PasswordChangeView.as_view(
        template_name="authentication/password_change.html",
        form_class=StyledPasswordChangeForm,
        success_url=reverse_lazy("accounts:profile"),
    )(request)


@admin_required
def user_list(request):
    q = (request.GET.get("q") or "").strip()
    role = request.GET.get("role") or ""
    status = request.GET.get("status") or ""
    users = User.objects.all().order_by("username")
    if q:
        users = users.filter(
            Q(username__icontains=q) | Q(email__icontains=q) | Q(display_name__icontains=q)
        )
    if role in Role.values:
        users = users.filter(role=role)
    if status == "active":
        users = users.filter(is_active=True)
    elif status == "inactive":
        users = users.filter(is_active=False)
    return render(
        request,
        "accounts/user_list.html",
        {
            "users": users,
            "q": q,
            "role": role,
            "status": status,
            "roles": Role.choices,
            "active_nav": "users",
        },
    )


@admin_required
def user_create(request):
    form = AdminUserCreateForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        user = form.save()
        log_audit(
            actor=request.user,
            action=AuditAction.USER_CREATED,
            description=f"Created user '{user.username}' with role {user.role}.",
            request=request,
            target_type="User",
            target_id=user.pk,
            metadata={"role": user.role},
        )
        messages.success(request, f"User '{user.username}' created.")
        return redirect("accounts:user_list")
    return render(
        request,
        "accounts/user_form.html",
        {"form": form, "mode": "create", "active_nav": "users"},
    )


def _other_active_admin_exists(exclude_pk: int) -> bool:
    return (
        User.objects.filter(is_active=True, role=Role.ADMIN)
        .exclude(pk=exclude_pk)
        .exclude(is_superuser=True)
        .exists()
        or User.objects.filter(is_active=True, is_superuser=True)
        .exclude(pk=exclude_pk)
        .exists()
    )


@admin_required
def user_edit(request, pk):
    user = get_object_or_404(User, pk=pk)
    old_role = user.role
    old_active = user.is_active
    form = AdminUserEditForm(request.POST or None, instance=user)
    if request.method == "POST" and form.is_valid():
        target = form.instance
        removing_admin = old_role == Role.ADMIN and (
            target.role != Role.ADMIN or not target.is_active
        )
        if removing_admin and not _other_active_admin_exists(target.pk):
            messages.error(
                request,
                "You cannot remove or deactivate the last active administrator.",
            )
            return render(
                request,
                "accounts/user_form.html",
                {"form": form, "mode": "edit", "edit_user": user, "active_nav": "users"},
            )
        if target.pk == request.user.pk and not target.is_active:
            messages.error(request, "You cannot deactivate your own account.")
            return redirect("accounts:user_edit", pk=user.pk)

        saved = form.save()
        if old_role != saved.role:
            log_audit(
                actor=request.user,
                action=AuditAction.ROLE_CHANGED,
                description=f"Role for '{saved.username}' changed from {old_role} to {saved.role}.",
                request=request,
                target_type="User",
                target_id=saved.pk,
                metadata={"old": old_role, "new": saved.role},
            )
        if old_active != saved.is_active:
            log_audit(
                actor=request.user,
                action=(
                    AuditAction.USER_REACTIVATED
                    if saved.is_active
                    else AuditAction.USER_DEACTIVATED
                ),
                description=f"User '{saved.username}' {'reactivated' if saved.is_active else 'deactivated'}.",
                request=request,
                target_type="User",
                target_id=saved.pk,
            )
        log_audit(
            actor=request.user,
            action=AuditAction.USER_UPDATED,
            description=f"Updated user '{saved.username}'.",
            request=request,
            target_type="User",
            target_id=saved.pk,
        )
        messages.success(request, f"User '{saved.username}' updated.")
        return redirect("accounts:user_list")
    return render(
        request,
        "accounts/user_form.html",
        {"form": form, "mode": "edit", "edit_user": user, "active_nav": "users"},
    )


@admin_required
def user_set_password(request, pk):
    user = get_object_or_404(User, pk=pk)
    form = StyledSetPasswordForm(user, request.POST or None)
    if request.method == "POST" and form.is_valid():
        form.save()
        user.last_password_change = timezone.now()
        user.must_change_password = True
        user.save(update_fields=["last_password_change", "must_change_password"])
        log_audit(
            actor=request.user,
            action=AuditAction.PASSWORD_SET,
            description=f"Password reset for user '{user.username}'.",
            request=request,
            target_type="User",
            target_id=user.pk,
        )
        messages.success(
            request,
            f"Password changed for '{user.username}'. Share it securely; the user should "
            "change it after signing in.",
        )
        return redirect("accounts:user_list")
    return render(
        request,
        "accounts/user_password.html",
        {"form": form, "edit_user": user, "active_nav": "users"},
    )


@admin_required
@require_POST
def user_toggle_active(request, pk):
    user = get_object_or_404(User, pk=pk)
    if user.pk == request.user.pk:
        messages.error(request, "You cannot deactivate your own account.")
        return redirect("accounts:user_list")
    if user.is_active and user.role == Role.ADMIN and not _other_active_admin_exists(user.pk):
        messages.error(request, "The last active administrator cannot be deactivated.")
        return redirect("accounts:user_list")
    user.is_active = not user.is_active
    user.save(update_fields=["is_active"])
    log_audit(
        actor=request.user,
        action=(
            AuditAction.USER_REACTIVATED if user.is_active else AuditAction.USER_DEACTIVATED
        ),
        description=f"User '{user.username}' {'reactivated' if user.is_active else 'deactivated'}.",
        request=request,
        target_type="User",
        target_id=user.pk,
    )
    messages.success(
        request, f"User '{user.username}' is now {'active' if user.is_active else 'inactive'}."
    )
    return redirect("accounts:user_list")


# ---------------------------------------------------------------------------
# Password reset flow (email is printed to the console in development)
# ---------------------------------------------------------------------------
class AppPasswordResetView(PasswordResetView):
    template_name = "authentication/password_reset.html"
    email_template_name = "authentication/password_reset_email.txt"
    html_email_template_name = None
    subject_template_name = "authentication/password_reset_subject.txt"
    success_url = reverse_lazy("accounts:password_reset_done")


class AppPasswordResetDoneView(PasswordResetDoneView):
    template_name = "authentication/password_reset_done.html"


class AppPasswordResetConfirmView(PasswordResetConfirmView):
    template_name = "authentication/password_reset_confirm.html"
    form_class = StyledSetPasswordForm
    success_url = reverse_lazy("accounts:password_reset_complete")


class AppPasswordResetCompleteView(PasswordResetCompleteView):
    template_name = "authentication/password_reset_complete.html"
