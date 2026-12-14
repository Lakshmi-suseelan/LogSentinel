from django.urls import path

from . import views

app_name = "log_ingest"

urlpatterns = [
    path("auth-events/", views.ingest_api, name="auth_events"),
]
