from __future__ import annotations

import logging

from apps.utils import get_client_ip

from .models import AuditLog

logger = logging.getLogger(__name__)


def log_audit(
    *,
    actor=None,
    action: str,
    description: str = "",
    request=None,
    target_type: str = "",
    target_id: str | int = "",
    metadata: dict | None = None,
    ip_address: str | None = None,
):
    """Write an immutable audit record. Never lets logging break a request."""
    try:
        return AuditLog.objects.create(
            actor=actor if getattr(actor, "pk", None) else None,
            actor_username=getattr(actor, "username", "") or "system",
            action=action,
            description=description,
            target_type=target_type,
            target_id=str(target_id)[:80],
            ip_address=ip_address or (get_client_ip(request) if request else None),
            metadata=metadata or {},
        )
    except Exception:  # pragma: no cover - audit failures must be logged, not raised
        logger.exception("Failed to write audit log: %s", action)
        return None
