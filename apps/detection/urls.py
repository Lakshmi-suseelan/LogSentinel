from django.urls import path

from . import views

app_name = "detection"

urlpatterns = [
    path("", views.rule_list, name="rules"),
    path("scan/", views.run_scan, name="run_scan"),
]
