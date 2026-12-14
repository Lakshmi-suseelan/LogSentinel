from django.test import TestCase
from django.urls import reverse

from apps.audit.models import AuditLog
from apps.monitoring.models import AuthStatus, LoginEvent

from .models import Role, User


class AuthenticationTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(
            username="analyst_test",
            password="Str0ng-Passw0rd!",
            role=Role.ANALYST,
            display_name="Test Analyst",
        )

    def test_anonymous_user_is_redirected_to_login(self):
        response = self.client.get(reverse("dashboard:overview"))
        self.assertEqual(response.status_code, 302)
        self.assertIn(reverse("accounts:login"), response["Location"])

    def test_login_page_is_public(self):
        response = self.client.get(reverse("accounts:login"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Sign in")

    def test_successful_login_records_event(self):
        response = self.client.post(
            reverse("accounts:login"),
            {"username": "analyst_test", "password": "Str0ng-Passw0rd!"},
            follow=False,
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(
            LoginEvent.objects.filter(
                username="analyst_test", status=AuthStatus.SUCCESS
            ).exists()
        )

    def test_administrator_login_is_audited(self):
        admin = User.objects.create_user(
            username="audited_admin",
            password="Str0ng-Passw0rd!",
            role=Role.ADMIN,
            is_staff=True,
        )
        response = self.client.post(
            reverse("accounts:login"),
            {"username": "audited_admin", "password": "Str0ng-Passw0rd!"},
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(
            AuditLog.objects.filter(actor=admin, action="AUTH_LOGIN").exists()
        )

    def test_failed_login_is_recorded(self):
        response = self.client.post(
            reverse("accounts:login"),
            {"username": "analyst_test", "password": "wrong-password"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(
            LoginEvent.objects.filter(
                username="analyst_test", status=AuthStatus.FAILURE
            ).exists()
        )

    def test_logout_requires_post(self):
        self.client.force_login(self.user)
        self.assertEqual(self.client.get(reverse("accounts:logout")).status_code, 405)
        response = self.client.post(reverse("accounts:logout"))
        self.assertEqual(response.status_code, 302)

    def test_role_helpers(self):
        self.assertTrue(self.user.is_analyst)
        self.assertTrue(self.user.can_manage_incidents)
        self.assertFalse(self.user.can_manage_security)
        self.assertFalse(self.user.can_view_audit)


class RoleAccessTests(TestCase):
    def setUp(self):
        self.admin = User.objects.create_user(
            username="admin_test",
            password="Str0ng-Passw0rd!",
            role=Role.ADMIN,
            is_staff=True,
            is_superuser=True,
        )
        self.analyst = User.objects.create_user(
            username="analyst_test",
            password="Str0ng-Passw0rd!",
            role=Role.ANALYST,
        )
        self.viewer = User.objects.create_user(
            username="viewer_test",
            password="Str0ng-Passw0rd!",
            role=Role.VIEWER,
        )

    def test_viewer_cannot_open_security_settings(self):
        self.client.force_login(self.viewer)
        response = self.client.get(reverse("settings_manager:settings"))
        self.assertEqual(response.status_code, 403)

    def test_analyst_cannot_manage_users(self):
        self.client.force_login(self.analyst)
        self.assertEqual(
            self.client.get(reverse("accounts:user_list")).status_code, 403
        )

    def test_admin_can_open_settings_and_users(self):
        self.client.force_login(self.admin)
        self.assertEqual(
            self.client.get(reverse("settings_manager:settings")).status_code, 200
        )
        self.assertEqual(
            self.client.get(reverse("accounts:user_list")).status_code, 200
        )

    def test_viewer_can_read_dashboards(self):
        self.client.force_login(self.viewer)
        self.assertEqual(self.client.get(reverse("dashboard:overview")).status_code, 200)
        self.assertEqual(
            self.client.get(reverse("monitoring:activity_list")).status_code, 200
        )
        self.assertEqual(
            self.client.get(reverse("reports:index")).status_code, 200
        )

    def test_viewer_cannot_acknowledge_alerts(self):
        from apps.alerts.models import Alert, AlertStatus

        alert = Alert.objects.create(
            title="Manual test alert",
            detection_type="MANUAL",
            severity="HIGH",
            dedup_key="manual:test",
            status=AlertStatus.NEW,
        )
        self.client.force_login(self.viewer)
        response = self.client.post(
            reverse("alerts:update_status", args=[alert.pk]),
            {"status": AlertStatus.ACKNOWLEDGED, "note": "attempt"},
        )
        self.assertEqual(response.status_code, 403)
        alert.refresh_from_db()
        self.assertEqual(alert.status, AlertStatus.NEW)
