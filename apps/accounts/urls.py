from django.urls import path
from django.contrib.auth import views as auth_views

from . import views
from .forms import StyledPasswordChangeForm
from django.urls import reverse_lazy

app_name = "accounts"

urlpatterns = [
    path("login/", views.ThrottledLoginView.as_view(), name="login"),
    path("logout/", views.AppLogoutView.as_view(), name="logout"),
    path("profile/", views.profile, name="profile"),
    path(
        "password-change/",
        auth_views.PasswordChangeView.as_view(
            template_name="authentication/password_change.html",
            form_class=StyledPasswordChangeForm,
            success_url=reverse_lazy("accounts:profile"),
        ),
        name="password_change",
    ),
    path("password-reset/", views.AppPasswordResetView.as_view(), name="password_reset"),
    path(
        "password-reset/done/",
        views.AppPasswordResetDoneView.as_view(),
        name="password_reset_done",
    ),
    path(
        "password-reset/<uidb64>/<token>/",
        views.AppPasswordResetConfirmView.as_view(),
        name="password_reset_confirm",
    ),
    path(
        "password-reset/complete/",
        views.AppPasswordResetCompleteView.as_view(),
        name="password_reset_complete",
    ),
    path("users/", views.user_list, name="user_list"),
    path("users/new/", views.user_create, name="user_create"),
    path("users/<int:pk>/edit/", views.user_edit, name="user_edit"),
    path("users/<int:pk>/password/", views.user_set_password, name="user_set_password"),
    path("users/<int:pk>/toggle/", views.user_toggle_active, name="user_toggle_active"),
]
