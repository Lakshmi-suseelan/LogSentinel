from datetime import timedelta

from django.core.cache import cache
from django.test import TestCase
from django.utils import timezone

from apps.alerts.models import Alert
from apps.ip_intelligence.models import IPWatchlist
from apps.monitoring.models import AuthStatus, EventType
from apps.monitoring.services import record_auth_event
from apps.settings_manager.models import SecuritySettings
from apps.settings_manager.services import invalidate_settings_cache

from .models import DetectionRule
from .risk import evaluate_event_risk
from .services import run_detection


def make_event(username, status, ip, timestamp, event_type=None):
    return record_auth_event(
        username=username,
        status=status,
        event_type=event_type
        or (EventType.LOGIN_FAILED if status == AuthStatus.FAILURE else EventType.LOGIN_SUCCESS),
        ip_address=ip,
        timestamp=timestamp,
        source_system="web",
        trigger_detection=False,
        analyze=False,
    )


class DetectionEngineTests(TestCase):
    def setUp(self):
        cache.clear()
        self.now = timezone.now().replace(microsecond=0)

    def tearDown(self):
        cache.clear()

    def test_brute_force_rule_creates_alert(self):
        for index in range(10):
            make_event(
                "victim",
                AuthStatus.FAILURE,
                "198.51.100.10",
                self.now - timedelta(seconds=index * 10),
            )
        result = run_detection(now=self.now)
        self.assertGreaterEqual(result["alerts_created"], 1)
        alert = Alert.objects.filter(detection_type="BRUTE_FORCE_IP").first()
        self.assertIsNotNone(alert)
        self.assertEqual(alert.source_ip, "198.51.100.10")
        self.assertGreaterEqual(alert.event_count, 10)
        self.assertIn(alert.severity, {"HIGH", "CRITICAL"})

    def test_repeated_runs_update_instead_of_duplicating(self):
        for index in range(10):
            make_event(
                "victim",
                AuthStatus.FAILURE,
                "198.51.100.11",
                self.now - timedelta(seconds=index * 10),
            )
        run_detection(now=self.now)
        first_count = Alert.objects.filter(detection_type="BRUTE_FORCE_IP").count()
        result = run_detection(now=self.now)
        second_count = Alert.objects.filter(detection_type="BRUTE_FORCE_IP").count()
        self.assertEqual(first_count, second_count)
        self.assertGreaterEqual(result["alerts_updated"], 1)

    def test_success_after_failures_is_critical(self):
        for index in range(5):
            make_event(
                "srv-admin",
                AuthStatus.FAILURE,
                "203.0.113.50",
                self.now - timedelta(minutes=8) + timedelta(seconds=index * 20),
            )
        make_event(
            "srv-admin",
            AuthStatus.SUCCESS,
            "203.0.113.50",
            self.now - timedelta(minutes=1),
        )
        run_detection(now=self.now)
        alert = Alert.objects.filter(detection_type="SUCCESS_AFTER_FAILURES").first()
        self.assertIsNotNone(alert)
        self.assertEqual(alert.severity, "CRITICAL")
        self.assertEqual(alert.username, "srv-admin")

    def test_watchlist_rule_alerts_on_activity(self):
        IPWatchlist.objects.create(
            ip="198.51.100.99", description="Test watchlist", is_active=True
        )
        make_event(
            "someone",
            AuthStatus.FAILURE,
            "198.51.100.99",
            self.now - timedelta(minutes=1),
        )
        run_detection(now=self.now)
        self.assertTrue(
            Alert.objects.filter(detection_type="WATCHLIST_IP").exists()
        )

    def test_detection_is_skipped_when_monitoring_disabled(self):
        SecuritySettings.objects.filter(pk=1).update(monitoring_enabled=False)
        invalidate_settings_cache()
        result = run_detection(now=self.now)
        self.assertTrue(result.get("skipped"))
        self.assertEqual(result["alerts_created"], 0)
        SecuritySettings.objects.filter(pk=1).update(monitoring_enabled=True)
        invalidate_settings_cache()

    def test_disabled_rule_is_not_evaluated(self):
        DetectionRule.objects.filter(key="BRUTE_FORCE_IP").update(enabled=False)
        for index in range(10):
            make_event(
                "victim",
                AuthStatus.FAILURE,
                "198.51.100.12",
                self.now - timedelta(seconds=index * 10),
            )
        run_detection(now=self.now)
        self.assertFalse(
            Alert.objects.filter(detection_type="BRUTE_FORCE_IP").exists()
        )


class RiskScoringTests(TestCase):
    def setUp(self):
        cache.clear()
        self.now = timezone.now().replace(microsecond=0)

    def tearDown(self):
        cache.clear()

    def test_new_ip_success_is_explained(self):
        make_event(
            "traveller",
            AuthStatus.SUCCESS,
            "10.10.10.10",
            self.now - timedelta(days=1),
        )
        event = make_event(
            "traveller",
            AuthStatus.SUCCESS,
            "10.10.10.20",
            self.now - timedelta(minutes=1),
        )
        evaluate_event_risk(event)
        event.refresh_from_db()
        self.assertGreater(event.risk_score, 0)
        self.assertTrue(
            any("First successful login" in reason for reason in event.risk_reasons)
        )

    def test_blocklisted_ip_raises_risk(self):
        from apps.ip_intelligence.models import IPBlocklist

        IPBlocklist.objects.create(ip="198.51.100.200", reason="Test block")
        cache.clear()
        event = make_event(
            "blocked-user",
            AuthStatus.FAILURE,
            "198.51.100.200",
            self.now - timedelta(minutes=1),
        )
        evaluate_event_risk(event)
        event.refresh_from_db()
        self.assertTrue(
            any("blocklisted" in reason.lower() for reason in event.risk_reasons)
        )
