from django.urls import path

from . import views

app_name = "monitoring"

urlpatterns = [
    path("", views.activity_list, name="activity_list"),
    path("export/", views.activity_export, name="activity_export"),
    path("<int:pk>/", views.event_detail, name="event_detail"),
]
