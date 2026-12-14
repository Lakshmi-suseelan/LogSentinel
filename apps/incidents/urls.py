from django.urls import path

from . import views

app_name = "incidents"

urlpatterns = [
    path("", views.incident_list, name="list"),
    path("new/", views.incident_create, name="create"),
    path("<int:pk>/", views.incident_detail, name="detail"),
    path("<int:pk>/edit/", views.incident_edit, name="edit"),
    path("<int:pk>/note/", views.incident_add_note, name="add_note"),
    path("<int:pk>/assign/", views.incident_assign, name="assign"),
    path("<int:pk>/status/", views.incident_status, name="status"),
]
