import json
import tempfile
from datetime import datetime, timezone as dt_timezone
from pathlib import Path

from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse

from apps.monitoring.models import AuthStatus, LoginEvent

from .models import LogSource, SourceHealth, SourceType
from .parsers import parse_auth_log_line, parse_lines
from .services import import_log_text, read_auth_log


def iso(minutes_ago: int = 1) -> str:
    now = datetime.now(dt_timezone.utc)
    return now.replace(microsecond=0).isoformat()


SAMPLE_LINES = [
    f"{iso()} demo-host sshd[1]: Failed password for admin from 198.51.100.23 port 41000 ssh2",
    f"{iso()} demo-host sshd[1]: Accepted password for admin from 198.51.100.23 port 41001 ssh2",
    "this line is not an authentication event",
]


class ParserTests(TestCase):
    def test_iso_line_with_host(self):
        line = (
            "2026-01-04T09:15:00+00:00 demo-web01 sshd[4242]: "
            "Failed password for root from 198.51.100.7 port 40000 ssh2"
        )
        event = parse_auth_log_line(line)
        self.assertIsNotNone(event)
        self.assertEqual(event["username"], "root")
        self.assertEqual(event["ip_address"], "198.51.100.7")
        self.assertEqual(event["status"], AuthStatus.FAILURE)
        self.assertEqual(event["event_type"], "SSH_FAILURE")
        self.assertEqual(event["hostname"], "demo-web01")

    def test_syslog_line_without_year(self):
        event = parse_auth_log_line(
            "Jan  4 09:15:00 demo-web01 sshd[4242]: Accepted publickey for alice "
            "from 10.20.30.11 port 51000 ssh2: RSA SHA256:demo"
        )
        self.assertIsNotNone(event)
        self.assertEqual(event["username"], "alice")
        self.assertEqual(event["status"], AuthStatus.SUCCESS)
        self.assertEqual(event["event_type"], "SSH_SUCCESS")

    def test_invalid_lines_are_skipped(self):
        self.assertIsNone(parse_auth_log_line("garbage"))
        self.assertIsNone(parse_auth_log_line(""))
        _, skipped = parse_lines(SAMPLE_LINES)
        self.assertEqual(skipped, 1)


class ImportTests(TestCase):
    def setUp(self):
        cache.clear()

    def tearDown(self):
        cache.clear()

    def test_import_deduplicates_repeated_lines(self):
        text = "\n".join(SAMPLE_LINES)
        first = import_log_text(
            text, source_name="Unit test sample", is_simulated=True
        )
        self.assertEqual(first["created"], 2)
        self.assertEqual(first["unparsed_lines"], 1)
        second = import_log_text(
            text, source_name="Unit test sample", is_simulated=True
        )
        self.assertEqual(second["created"], 0)
        self.assertEqual(second["duplicates"], 2)
        self.assertEqual(LoginEvent.objects.count(), 2)

    def test_incremental_file_reading(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.log"
            path.write_text("\n".join(SAMPLE_LINES[:2]) + "\n", encoding="utf-8")
            source = LogSource.objects.create(
                name="Incremental test source",
                source_type=SourceType.LINUX_AUTH,
                path=str(path),
            )
            first = read_auth_log(source)
            self.assertEqual(first["created"], 2)
            source.refresh_from_db()
            self.assertEqual(source.health, SourceHealth.HEALTHY)
            self.assertGreater(source.last_position, 0)

            second = read_auth_log(source)
            self.assertEqual(second["created"], 0)

            with path.open("a", encoding="utf-8") as handle:
                handle.write(SAMPLE_LINES[0].replace("admin", "newuser") + "\n")
            third = read_auth_log(source)
            self.assertEqual(third["created"], 1)

            path.write_text("", encoding="utf-8")
            rotated = read_auth_log(source)
            self.assertEqual(rotated["created"], 0)
            source.refresh_from_db()
            self.assertEqual(source.last_position, 0)

    def test_missing_file_sets_source_health(self):
        source = LogSource.objects.create(
            name="Missing file source",
            source_type=SourceType.LINUX_AUTH,
            path="C:/definitely/not/a/real/auth.log",
        )
        result = read_auth_log(source)
        self.assertIn("error", result)
        source.refresh_from_db()
        self.assertEqual(source.health, SourceHealth.MISSING)
        self.assertIn("not found", source.status_message.lower())


@override_settings(SECURITY_INGEST_TOKEN="unit-test-token", INGEST_MAX_LINES=100)
class IngestApiTests(TestCase):
    def setUp(self):
        cache.clear()

    def tearDown(self):
        cache.clear()

    def _payload(self):
        return {
            "source_name": "API test collector",
            "hostname": "demo-api",
            "lines": SAMPLE_LINES[:2],
        }

    def test_missing_token_is_rejected(self):
        response = self.client.post(
            reverse("log_ingest:auth_events"),
            data=json.dumps(self._payload()),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 401)

    def test_wrong_token_is_rejected(self):
        response = self.client.post(
            reverse("log_ingest:auth_events"),
            data=json.dumps(self._payload()),
            content_type="application/json",
            HTTP_X_INGEST_TOKEN="wrong",
        )
        self.assertEqual(response.status_code, 401)

    def test_valid_batch_is_ingested_once(self):
        response = self.client.post(
            reverse("log_ingest:auth_events"),
            data=json.dumps(self._payload()),
            content_type="application/json",
            HTTP_X_INGEST_TOKEN="unit-test-token",
        )
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["created"], 2)
        self.assertEqual(body["unparsed_lines"], 0)
        self.assertTrue(
            LogSource.objects.filter(name="API test collector").exists()
        )

        duplicate = self.client.post(
            reverse("log_ingest:auth_events"),
            data=json.dumps(self._payload()),
            content_type="application/json",
            HTTP_X_INGEST_TOKEN="unit-test-token",
        )
        self.assertEqual(duplicate.status_code, 200)
        self.assertEqual(duplicate.json()["created"], 0)

    def test_bad_json_is_rejected(self):
        response = self.client.post(
            reverse("log_ingest:auth_events"),
            data="{not json",
            content_type="application/json",
            HTTP_X_INGEST_TOKEN="unit-test-token",
        )
        self.assertEqual(response.status_code, 400)
