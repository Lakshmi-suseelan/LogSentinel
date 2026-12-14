"""Application-level IP blocking.

This intentionally does NOT touch operating-system firewall rules. A blocked IP
simply receives HTTP 403 from this Django application.
"""
from django.http import HttpResponseForbidden
from django.shortcuts import render

from apps.utils import get_client_ip

from .services import is_ip_blocked


class IPBlockMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        path = request.path
        if not path.startswith(("/static/", "/media/", "/health/")):
            ip = get_client_ip(request)
            if ip and is_ip_blocked(ip):
                return render(
                    request,
                    "errors/403.html",
                    {
                        "reason": (
                            "Access from your IP address has been blocked by application "
                            "policy. Contact the SOC administrator if you believe this is an error."
                        )
                    },
                    status=403,
                )
        return self.get_response(request)
