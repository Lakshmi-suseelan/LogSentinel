"""Authentication related middleware: login enforcement and idle timeouts."""
from __future__ import annotations

import time

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import logout
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme

from apps.settings_manager.services import get_security_settings

# Paths that can be reached without authentication.
PUBLIC_PREFIXES = (
    "/accounts/login/",
    "/accounts/password-reset/",
    "/api/ingest/",
    "/health/",
    "/static/",
    "/media/",
    "/favicon.ico",
    "/django-admin/login/",
    "/django-admin/password_reset/",
)


class LoginRequiredMiddleware:
    """Protect every application page by default (deny-by-default)."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        if user is not None and not user.is_authenticated:
            path = request.path
            if not any(path.startswith(prefix) for prefix in PUBLIC_PREFIXES):
                from django.contrib.auth.views import redirect_to_login

                if path.startswith("/api/"):
                    from django.http import JsonResponse

                    return JsonResponse(
                        {"detail": "Authentication required."}, status=401
                    )
                return redirect_to_login(
                    request.get_full_path(),
                    reverse("accounts:login"),
                )
        return self.get_response(request)


class IdleSessionTimeoutMiddleware:
    """Log users out after the configured idle period (Security Settings)."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated:
            cfg = get_security_settings()
            timeout_minutes = max(5, cfg.session_timeout_minutes)
            now = int(time.time())
            last = request.session.get("_last_activity")
            if last and now - int(last) > timeout_minutes * 60:
                logout(request)
                messages.info(
                    request,
                    "You were signed out after a period of inactivity.",
                )
                return redirect("accounts:login")
            request.session["_last_activity"] = now
        return self.get_response(request)


def csrf_failure(request, reason=""):
    """Friendly CSRF failure response."""
    return render(
        request,
        "errors/403.html",
        {"reason": "Your form session expired or the CSRF token was invalid."},
        status=403,
    )
