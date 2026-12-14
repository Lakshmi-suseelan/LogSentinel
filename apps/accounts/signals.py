"""Turn Django authentication signals into normalized login events.

Only usernames, IPs and metadata are stored — never credentials or passwords.
"""
import logging

from django.contrib.auth.signals import (
    user_logged_in,
    user_logged_out,
    user_login_failed,
)
from django.dispatch import receiver

logger = logging.getLogger(__name__)


@receiver(user_logged_in)
def handle_user_logged_in(sender, request, user, **kwargs):
    from apps.audit.services import log_audit
    from apps.monitoring.services import record_web_event

    try:
        record_web_event(
            username=user.username,
            status="SUCCESS",
            event_type="LOGIN_SUCCESS",
            request=request,
            user=user,
        )
        if user.is_admin_role:
            log_audit(
                actor=user,
                action="AUTH_LOGIN",
                description=f"Administrator {user.username} signed in.",
                request=request,
            )
    except Exception:  # pragma: no cover - never break authentication
        logger.exception("Failed to record successful login event")


@receiver(user_login_failed)
def handle_user_login_failed(sender, credentials, request=None, **kwargs):
    from apps.monitoring.services import record_web_event

    try:
        username = (credentials or {}).get("username", "") or "unknown"
        from apps.accounts.models import User

        exists = User.objects.filter(username__iexact=username).exists()
        record_web_event(
            username=username,
            status="FAILURE",
            event_type="LOGIN_FAILED" if exists else "INVALID_USER",
            request=request,
            failure_reason=(
                "Incorrect password" if exists else "Unknown username"
            ),
        )
    except Exception:  # pragma: no cover - never break authentication
        logger.exception("Failed to record failed login event")


@receiver(user_logged_out)
def handle_user_logged_out(sender, request, user, **kwargs):
    from apps.audit.services import log_audit
    from apps.monitoring.services import record_web_event

    if user is None:
        return
    try:
        record_web_event(
            username=user.username,
            status="SUCCESS",
            event_type="LOGOUT",
            request=request,
            user=user,
        )
        if user.is_admin_role:
            log_audit(
                actor=user,
                action="AUTH_LOGOUT",
                description=f"Administrator {user.username} signed out.",
                request=request,
            )
    except Exception:  # pragma: no cover
        logger.exception("Failed to record logout event")
