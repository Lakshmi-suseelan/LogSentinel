from django.conf import settings

from .services import get_security_settings


def site_settings(request):
    user = getattr(request, "user", None)
    cfg = None
    if user is not None and user.is_authenticated:
        cfg = get_security_settings()
    return {
        "site_name": settings.SITE_NAME,
        "security_config": cfg,
        "debug": settings.DEBUG,
    }
