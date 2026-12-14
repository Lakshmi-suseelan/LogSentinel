from django.core.cache import cache
from django.test import TestCase
from django.urls import reverse

from apps.accounts.models import Role, User

from .models import IPBlocklist, IPIntelligence, IPWatchlist
from .services import is_ip_blocked, is_ip_watched, lookup_ip


class LookupTests(TestCase):
    def setUp(self):
        cache.clear()

    def tearDown(self):
        cache.clear()

    def test_private_address_is_not_sent_to_external_service(self):
        intel = lookup_ip("10.20.30.40")
        self.assertFalse(intel.is_public)
        self.assertFalse(intel.success)
        self.assertEqual(intel.source, "local")
        self.assertIn("Private", intel.note)
        self.assertTrue(IPIntelligence.objects.filter(ip="10.20.30.40").exists())

    def test_watch_and_block_helpers(self):
        IPWatchlist.objects.create(ip="198.51.100.40", is_active=True)
        IPBlocklist.objects.create(ip="198.51.100.41", reason="unit test")
        self.assertTrue(is_ip_watched("198.51.100.40"))
        self.assertTrue(is_ip_blocked("198.51.100.41"))
        self.assertFalse(is_ip_watched("198.51.100.42"))
        self.assertFalse(is_ip_blocked(None))


class IPActionViewTests(TestCase):
    def setUp(self):
        cache.clear()
        self.admin = User.objects.create_user(
            username="ip_admin",
            password="Str0ng-Passw0rd!",
            role=Role.ADMIN,
            is_staff=True,
        )
        self.viewer = User.objects.create_user(
            username="ip_viewer",
            password="Str0ng-Passw0rd!",
            role=Role.VIEWER,
        )

    def tearDown(self):
        cache.clear()

    def test_admin_can_watch_and_unwatch_ip(self):
        self.client.force_login(self.admin)
        response = self.client.post(
            reverse("ip_intelligence:watch_add"),
            {"ip": "198.51.100.50", "description": "Unit test", "reason": "Testing"},
        )
        self.assertEqual(response.status_code, 302)
        entry = IPWatchlist.objects.get(ip="198.51.100.50")
        self.assertTrue(entry.is_active)

        response = self.client.post(
            reverse("ip_intelligence:watch_remove", args=[entry.ip])
        )
        self.assertEqual(response.status_code, 302)
        entry.refresh_from_db()
        self.assertFalse(entry.is_active)
        self.assertFalse(is_ip_watched(entry.ip))

    def test_blocking_an_ip_blocks_http_requests(self):
        self.client.force_login(self.admin)
        response = self.client.post(
            reverse("ip_intelligence:block_add"),
            {"ip": "203.0.113.77", "reason": "Unit test block"},
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(IPBlocklist.objects.filter(ip="203.0.113.77").exists())
        self.assertTrue(is_ip_blocked("203.0.113.77"))

        blocked = self.client.get(
            reverse("accounts:login"), REMOTE_ADDR="203.0.113.77"
        )
        self.assertEqual(blocked.status_code, 403)
        self.assertContains(
            blocked, "blocked by application", status_code=403
        )

    def test_viewer_cannot_block_an_ip(self):
        self.client.force_login(self.viewer)
        response = self.client.post(
            reverse("ip_intelligence:block_add"),
            {"ip": "203.0.113.78", "reason": "Should not work"},
        )
        self.assertEqual(response.status_code, 403)
        self.assertFalse(IPBlocklist.objects.filter(ip="203.0.113.78").exists())

    def test_viewer_can_view_ip_list_and_detail(self):
        self.client.force_login(self.viewer)
        self.assertEqual(
            self.client.get(reverse("ip_intelligence:list")).status_code, 200
        )
        self.assertEqual(
            self.client.get(
                reverse("ip_intelligence:detail", args=["198.51.100.40"])
            ).status_code,
            200,
        )

    def test_invalid_ip_returns_404(self):
        self.client.force_login(self.viewer)
        response = self.client.get(
            reverse("ip_intelligence:detail", args=["not-an-ip"])
        )
        self.assertEqual(response.status_code, 404)
