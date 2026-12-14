from django.urls import path

from . import views

app_name = "settings_manager"

urlpatterns = [
    path("", views.settings_page, name="settings"),
    path("rules/<int:pk>/", views.rule_edit, name="rule_edit"),
]
