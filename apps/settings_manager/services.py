"""Access helpers for the singleton security settings."""
from __future__ import annotations

import logging

from django.core.cache import cache

logger = logging.getLogger(__name__)

CACHE_KEY = "security_settings_singleton"
CACHE_SECONDS = 30


def ensure_settings():
    from .models import SecuritySettings

    obj, _ = SecuritySettings.objects.get_or_create(pk=1)
    return obj


def get_security_settings():
    """Return cached settings, falling back to safe defaults if DB is not ready."""
    cached = cache.get(CACHE_KEY)
    if cached is not None:
        return cached
    from .models import SecuritySettings

    try:
        obj, _ = SecuritySettings.objects.get_or_create(pk=1)
        cache.set(CACHE_KEY, obj, CACHE_SECONDS)
        return obj
    except Exception:  # database not migrated yet / transient failure
        logger.debug("Security settings unavailable, using defaults")
        return SecuritySettings(pk=1)


def invalidate_settings_cache() -> None:
    cache.delete(CACHE_KEY)
