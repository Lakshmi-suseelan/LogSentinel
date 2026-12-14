from django.urls import path

from . import views

app_name = "log_collector"

urlpatterns = [
    path("", views.source_list, name="sources"),
    path("import/", views.sample_upload, name="sample_upload"),
    path("create/", views.source_create, name="source_create"),
    path("<int:pk>/", views.source_detail, name="source_detail"),
    path("<int:pk>/toggle/", views.source_toggle, name="source_toggle"),
    path("<int:pk>/collect/", views.source_collect, name="source_collect"),
]
