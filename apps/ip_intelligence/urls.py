from django.urls import path

from . import views

app_name = "ip_intelligence"

urlpatterns = [
    path("", views.ip_list, name="list"),
    path("watchlist/", views.watchlist_page, name="watchlist"),
    path("blocklist/", views.blocklist_page, name="blocklist"),
    path("watch/add/", views.watch_add, name="watch_add"),
    path("watch/<str:ip>/add/", views.watch_add, name="watch_add_ip"),
    path("watch/<str:ip>/remove/", views.watch_remove, name="watch_remove"),
    path("block/add/", views.block_add, name="block_add"),
    path("block/<str:ip>/add/", views.block_add, name="block_add_ip"),
    path("block/<str:ip>/remove/", views.block_remove, name="block_remove"),
    path("<str:ip>/lookup/", views.ip_lookup_view, name="lookup"),
    path("<str:ip>/", views.ip_detail, name="detail"),
]
