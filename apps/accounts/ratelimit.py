"""Lightweight cache based rate limiting for authentication endpoints."""
from django.core.cache import cache

from apps.settings_manager.services import get_security_settings


def _key(scope: str, identifier: str) -> str:
    return f"ratelimit:{scope}:{identifier}"


def is_rate_limited(scope: str, identifier: str) -> tuple[bool, int]:
    cfg = get_security_settings()
    limit = cfg.login_rate_limit_attempts if scope == "login" else 30
    window = cfg.login_rate_limit_window_minutes if scope == "login" else 5
    current = cache.get(_key(scope, identifier), 0)
    return current >= limit, max(0, limit - current)


def register_attempt(scope: str, identifier: str) -> None:
    cfg = get_security_settings()
    window = cfg.login_rate_limit_window_minutes if scope == "login" else 5
    key = _key(scope, identifier)
    try:
        cache.incr(key)
    except ValueError:
        cache.set(key, 1, timeout=max(1, window) * 60)


def reset_attempts(scope: str, identifier: str) -> None:
    cache.delete(_key(scope, identifier))
