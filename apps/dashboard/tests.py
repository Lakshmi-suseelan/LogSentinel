from django.core.cache import cache
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from apps.accounts.models import Role, User
from apps.alerts.models import Alert, AlertStatus
from apps.detection.models import DetectionRule
from apps.incidents.models import Incident, IncidentStatus
from apps.settings_manager.models import SecuritySettings
from apps.settings_manager.services import invalidate_settings_cache


class SidebarPageTests(TestCase):
    """Every sidebar destination must render for an administrator."""

    def setUp(self):
        cache.clear()
        self.admin = User.objects.create_user(
            username="ui_admin",
            password="Str0ng-Passw0rd!",
            role=Role.ADMIN,
            is_staff=True,
        )
        self.client.force_login(self.admin)

    def tearDown(self):
        cache.clear()

    def test_all_primary_pages_render(self):
        paths = [
            reverse("dashboard:overview"),
            reverse("monitoring:activity_list"),
            reverse("analytics:index"),
            reverse("detection:rules"),
            reverse("ip_intelligence:list"),
            reverse("ip_intelligence:watchlist"),
            reverse("ip_intelligence:blocklist"),
            reverse("alerts:list"),
            reverse("alerts:notifications"),
            reverse("incidents:list"),
            reverse("incidents:create"),
            reverse("reports:index"),
            reverse("log_collector:sources"),
            reverse("audit:list"),
            reverse("settings_manager:settings"),
            reverse("accounts:profile"),
            reverse("accounts:user_list"),
        ]
        for path in paths:
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)


class AdminActionTests(TestCase):
    def setUp(self):
        cache.clear()
        self.admin = User.objects.create_user(
            username="action_admin",
            password="Str0ng-Passw0rd!",
            role=Role.ADMIN,
            is_staff=True,
        )
        self.client.force_login(self.admin)

    def tearDown(self):
        cache.clear()

    def test_alert_status_and_note_actions(self):
        alert = Alert.objects.create(
            title="Action test alert",
            detection_type="MANUAL",
            severity="HIGH",
            dedup_key="manual:action-test",
            status=AlertStatus.NEW,
        )
        self.assertTrue(alert.alert_id.startswith("ALT-"))
        self.client.post(
            reverse("alerts:add_note", args=[alert.pk]),
            {"note": "Reviewing the source address."},
        )
        response = self.client.post(
            reverse("alerts:update_status", args=[alert.pk]),
            {"status": AlertStatus.ACKNOWLEDGED, "note": "Acknowledged by test."},
        )
        self.assertEqual(response.status_code, 302)
        alert.refresh_from_db()
        self.assertEqual(alert.status, AlertStatus.ACKNOWLEDGED)
        self.assertTrue(alert.notes.filter(note__contains="Reviewing").exists())

    def test_incident_create_generates_tracking_id(self):
        response = self.client.post(
            reverse("incidents:create"),
            {
                "title": "Form-created incident",
                "description": "Created through the incident form.",
                "severity": "MEDIUM",
                "assigned_to": self.admin.pk,
                "source_ip": "198.51.100.60",
                "username": "form-user",
                "resolution_summary": "",
            },
        )
        self.assertEqual(response.status_code, 302)
        incident = Incident.objects.get(title="Form-created incident")
        self.assertTrue(incident.incident_id.startswith("INC-"))

    def test_incident_status_and_note_actions(self):
        incident = Incident.objects.create(
            title="Action test incident",
            description="Created by the integration test.",
            severity="HIGH",
            created_by=self.admin,
            assigned_to=self.admin,
        )
        self.client.post(
            reverse("incidents:add_note", args=[incident.pk]),
            {"note": "Initial triage complete."},
        )
        response = self.client.post(
            reverse("incidents:status", args=[incident.pk]),
            {
                "status": IncidentStatus.IN_PROGRESS,
                "note": "Moved to investigation.",
                "resolution_summary": "",
            },
        )
        self.assertEqual(response.status_code, 302)
        incident.refresh_from_db()
        self.assertEqual(incident.status, IncidentStatus.IN_PROGRESS)
        self.assertTrue(incident.notes.filter(note__contains="Initial triage").exists())

    def test_rule_edit_saves_changes(self):
        rule = DetectionRule.objects.get(key="BRUTE_FORCE_IP")
        new_threshold = rule.threshold + 2
        response = self.client.post(
            reverse("settings_manager:rule_edit", args=[rule.pk]),
            {
                "enabled": "on",
                "threshold": new_threshold,
                "secondary_threshold": rule.secondary_threshold or "",
                "window_minutes": rule.window_minutes,
                "severity": rule.severity,
                "risk_score": rule.risk_score,
                "cooldown_minutes": rule.cooldown_minutes or "",
                "recommended_steps": rule.recommended_steps,
            },
        )
        self.assertEqual(response.status_code, 302)
        rule.refresh_from_db()
        self.assertEqual(rule.threshold, new_threshold)

    def test_security_settings_save(self):
        current = SecuritySettings.objects.get(pk=1)
        payload = {
            "monitoring_enabled": "on" if current.monitoring_enabled else "",
            "automatic_detection": "on" if current.automatic_detection else "",
            "alert_cooldown_minutes": current.alert_cooldown_minutes,
            "off_hours_start": current.off_hours_start,
            "off_hours_end": current.off_hours_end,
            "risk_weight_new_ip": current.risk_weight_new_ip,
            "risk_weight_off_hours": current.risk_weight_off_hours,
            "risk_weight_recent_failures": current.risk_weight_recent_failures,
            "risk_weight_watchlist": current.risk_weight_watchlist,
            "risk_weight_blocklist": current.risk_weight_blocklist,
            "risk_weight_country_change": current.risk_weight_country_change,
            "login_rate_limit_attempts": current.login_rate_limit_attempts,
            "login_rate_limit_window_minutes": current.login_rate_limit_window_minutes,
            "session_timeout_minutes": current.session_timeout_minutes,
            "geo_lookup_enabled": "on" if current.geo_lookup_enabled else "",
            "email_notifications_enabled": (
                "on" if current.email_notifications_enabled else ""
            ),
            "notification_recipients": current.notification_recipients,
            "ingest_enabled": "on" if current.ingest_enabled else "",
        }
        payload = {key: str(value) for key, value in payload.items() if value != ""}
        original = current.alert_cooldown_minutes
        payload["alert_cooldown_minutes"] = original + 1
        response = self.client.post(reverse("settings_manager:settings"), payload)
        self.assertEqual(response.status_code, 302)
        current.refresh_from_db()
        self.assertEqual(current.alert_cooldown_minutes, original + 1)
        self.assertEqual(current.updated_by, self.admin)
        invalidate_settings_cache()

    def test_user_create_form(self):
        response = self.client.post(
            reverse("accounts:user_create"),
            {
                "username": "new_viewer",
                "email": "new.viewer@example.com",
                "display_name": "New Viewer",
                "role": Role.VIEWER,
                "password1": "Str0ng-Passw0rd!",
                "password2": "Str0ng-Passw0rd!",
                "is_active": "on",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(User.objects.filter(username="new_viewer").exists())
