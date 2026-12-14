from django.urls import path

from . import views

app_name = "alerts"

urlpatterns = [
    path("", views.alert_list, name="list"),
    path("notifications/", views.notification_list, name="notifications"),
    path("notifications/<int:pk>/read/", views.notification_mark_read, name="notification_read"),
    path(
        "notifications/read-all/",
        views.notifications_mark_all_read,
        name="notifications_read_all",
    ),
    path("<int:pk>/", views.alert_detail, name="detail"),
    path("<int:pk>/status/", views.alert_update_status, name="update_status"),
    path("<int:pk>/note/", views.alert_add_note, name="add_note"),
    path("<int:pk>/incident/", views.alert_create_incident, name="create_incident"),
]
