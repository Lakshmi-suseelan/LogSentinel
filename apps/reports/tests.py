from datetime import timedelta

from django.core.cache import cache
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from apps.accounts.models import Role, User
from apps.monitoring.models import AuthStatus, EventType
from apps.monitoring.services import record_auth_event

from .services import REPORTS, build_report


class ReportTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = User.objects.create_user(
            username="report_admin",
            password="Str0ng-Passw0rd!",
            role=Role.ADMIN,
            is_staff=True,
        )
        now = timezone.now()
        record_auth_event(
            username="report_user",
            status=AuthStatus.SUCCESS,
            event_type=EventType.LOGIN_SUCCESS,
            ip_address="10.0.0.5",
            timestamp=now - timedelta(hours=2),
            trigger_detection=False,
        )
        record_auth_event(
            username="report_user",
            status=AuthStatus.FAILURE,
            event_type=EventType.LOGIN_FAILED,
            ip_address="198.51.100.30",
            timestamp=now - timedelta(hours=1),
            failure_reason="Incorrect password",
            trigger_detection=False,
        )

    def setUp(self):
        cache.clear()
        self.client.force_login(self.admin)

    def tearDown(self):
        cache.clear()

    def test_every_report_builds(self):
        for slug in REPORTS:
            with self.subTest(slug=slug):
                report = build_report(slug)
                self.assertEqual(report["slug"], slug)
                self.assertIn("summary", report)
                self.assertIn("columns", report)
                self.assertIn("rows", report)

    def test_report_index_lists_all_reports(self):
        response = self.client.get(reverse("reports:index"))
        self.assertEqual(response.status_code, 200)
        for meta in REPORTS.values():
            self.assertContains(response, meta["title"])

    def test_report_detail_renders(self):
        response = self.client.get(reverse("reports:detail", args=["weekly"]))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Weekly Login Report")

    def test_unknown_report_returns_404(self):
        response = self.client.get(reverse("reports:detail", args=["nope"]))
        self.assertEqual(response.status_code, 404)

    def test_csv_export(self):
        response = self.client.get(
            reverse("reports:detail", args=["failed"]), {"export": "csv"}
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response["Content-Type"].startswith("text/csv"))
        self.assertIn("attachment;", response["Content-Disposition"])
        self.assertIn(b"Sentinel SOC Report", response.content)
        self.assertIn(b"report_user", response.content)

    def test_pdf_export(self):
        response = self.client.get(
            reverse("reports:detail", args=["incident"]), {"export": "pdf"}
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "application/pdf")
        self.assertTrue(response.content.startswith(b"%PDF"))

    def test_activity_csv_export(self):
        response = self.client.get(reverse("monitoring:activity_export"))
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response["Content-Type"].startswith("text/csv"))
        self.assertIn(b"report_user", response.content)

    def test_anonymous_cannot_export_reports(self):
        self.client.logout()
        response = self.client.get(
            reverse("reports:detail", args=["failed"]), {"export": "csv"}
        )
        self.assertEqual(response.status_code, 302)
