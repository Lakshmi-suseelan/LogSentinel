"""Root URL configuration."""
from django.conf import settings
from django.conf.urls.static import static
from django.contrib import admin
from django.urls import include, path

from apps.dashboard.views import health_check

urlpatterns = [
    path("django-admin/", admin.site.urls),
    path("health/", health_check, name="health"),
    path("accounts/", include("apps.accounts.urls")),
    path("activity/", include("apps.monitoring.urls")),
    path("analytics/", include("apps.dashboard.urls_analytics")),
    path("detection/", include("apps.detection.urls")),
    path("ip-intelligence/", include("apps.ip_intelligence.urls")),
    path("alerts/", include("apps.alerts.urls")),
    path("incidents/", include("apps.incidents.urls")),
    path("reports/", include("apps.reports.urls")),
    path("log-sources/", include("apps.log_collector.urls")),
    path("audit/", include("apps.audit.urls")),
    path("settings/", include("apps.settings_manager.urls")),
    path("api/ingest/", include("apps.log_collector.api_urls")),
    path("", include("apps.dashboard.urls")),
] + static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)

handler403 = "apps.dashboard.views.error_403"
handler404 = "apps.dashboard.views.error_404"
handler500 = "apps.dashboard.views.error_500"
