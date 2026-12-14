"""Create a realistic demo dataset for the SOC dashboard.

The command is safe to re-run: users are created once, and the simulated event
dataset is only generated when it is missing. Use ``--reset`` to rebuild the
simulated events, alerts, demo incidents and simulated IP intelligence.
"""
from __future__ import annotations

import random
from datetime import datetime, time, timedelta

from django.core.management.base import BaseCommand
from django.db import transaction
from django.utils import timezone

from apps.accounts.models import Role, User
from apps.alerts.models import Alert, Notification
from apps.alerts.services import set_alert_status
from apps.audit.models import AuditAction, AuditLog
from apps.audit.services import log_audit
from apps.detection.services import run_detection
from apps.incidents.models import Incident, IncidentNote, IncidentStatus, IncidentTimeline
from apps.incidents.services import add_timeline, change_status, create_incident
from apps.ip_intelligence.models import IPBlocklist, IPIntelligence, IPWatchlist
from apps.ip_intelligence.services import clear_ip_cache
from apps.log_collector.models import LogSource, SourceHealth, SourceType
from apps.monitoring.models import AuthStatus, EventType, LoginEvent, RiskLevel
from apps.monitoring.services import get_web_log_source, record_auth_event

DEMO_USERS = [
    {
        "username": "admin",
        "password": "Admin@12345",
        "role": Role.ADMIN,
        "display_name": "Aarav Mehta",
        "email": "admin@sentinel-soc.local",
        "department": "Security Operations",
        "job_title": "SOC Manager",
        "is_staff": True,
        "is_superuser": True,
    },
    {
        "username": "analyst",
        "password": "Analyst@12345",
        "role": Role.ANALYST,
        "display_name": "Neha Kapoor",
        "email": "analyst@sentinel-soc.local",
        "department": "Security Operations",
        "job_title": "Tier 2 Security Analyst",
        "is_staff": True,
        "is_superuser": False,
    },
    {
        "username": "viewer",
        "password": "Viewer@12345",
        "role": Role.VIEWER,
        "display_name": "Rohan Iyer",
        "email": "viewer@sentinel-soc.local",
        "department": "Compliance",
        "job_title": "Risk & Compliance Reviewer",
        "is_staff": False,
        "is_superuser": False,
    },
    {
        "username": "priya.sharma",
        "password": "Priya@12345",
        "role": Role.VIEWER,
        "display_name": "Priya Sharma",
        "email": "priya.sharma@sentinel-soc.local",
        "department": "Engineering",
        "job_title": "Staff Engineer",
        "is_staff": False,
        "is_superuser": False,
    },
    {
        "username": "rahul.verma",
        "password": "Rahul@12345",
        "role": Role.VIEWER,
        "display_name": "Rahul Verma",
        "email": "rahul.verma@sentinel-soc.local",
        "department": "Finance",
        "job_title": "Finance Controller",
        "is_staff": False,
        "is_superuser": False,
    },
]

OFFICE_IPS = ["10.20.30.11", "10.20.30.12", "10.20.30.13", "10.20.30.21", "10.20.30.22"]
OFFICE_IP_POOL = OFFICE_IPS + ["10.20.30.31", "10.20.30.41"]

SIMULATED_INTEL = {
    "198.51.100.23": ("Netherlands", "NL", "Amsterdam", "Simulated bulletproof hosting"),
    "198.51.100.77": ("Russia", "RU", "Moscow", "Simulated residential proxy range"),
    "198.51.100.150": ("Vietnam", "VN", "Hanoi", "Simulated cloud VPS"),
    "203.0.113.20": ("Germany", "DE", "Frankfurt", "Simulated corporate VPN exit"),
    "203.0.113.21": ("Singapore", "SG", "Singapore", "Simulated corporate VPN exit"),
    "203.0.113.55": ("Brazil", "BR", "Sao Paulo", "Simulated compromised VPS"),
    "203.0.113.99": ("China", "CN", "Shenzhen", "Simulated scanning host"),
}

LINUX_SOURCE_NAME = "Demo Linux SSH Collector"
DEMO_PREFIX = "[Demo]"


def _local_dt(day, hour, minute=0):
    naive = datetime.combine(day, time(hour=hour, minute=minute))
    return timezone.make_aware(naive, timezone.get_current_timezone())


class Command(BaseCommand):
    help = "Seed demo users, simulated login events, alerts, incidents and IP intelligence."

    def add_arguments(self, parser):
        parser.add_argument(
            "--reset",
            action="store_true",
            help="Delete the previous simulated demo dataset before regenerating it.",
        )
        parser.add_argument(
            "--reset-passwords",
            action="store_true",
            help="Reset the documented demo passwords even for existing accounts.",
        )
        parser.add_argument(
            "--no-detection",
            action="store_true",
            help="Create events without running the detection engine.",
        )

    def handle(self, *args, **options):
        with transaction.atomic():
            users = self._ensure_users(options["reset_passwords"])
            if options["reset"]:
                self._reset_demo_data()
            if LoginEvent.objects.filter(is_simulated=True).exists():
                self.stdout.write(
                    self.style.WARNING(
                        "Simulated demo events already exist; skipping event generation. "
                        "Use --reset to rebuild the demo dataset."
                    )
                )
            else:
                self._create_demo_events(users)
                self._create_ip_intelligence()
                self._create_watch_and_block_entries(users)

            if not options["no_detection"]:
                self._run_detection()
                self._create_incidents(users)
                self._create_demo_audit(users)

            self._update_sources()
            self._print_summary()

    # ------------------------------------------------------------------ users
    def _ensure_users(self, reset_passwords: bool) -> dict[str, User]:
        users: dict[str, User] = {}
        for definition in DEMO_USERS:
            password = definition["password"]
            defaults = {
                key: value
                for key, value in definition.items()
                if key not in {"username", "password"}
            }
            user, created = User.objects.get_or_create(
                username=definition["username"], defaults=defaults
            )
            changed = False
            for field in (
                "role",
                "display_name",
                "email",
                "department",
                "job_title",
                "is_staff",
                "is_superuser",
            ):
                value = defaults.get(field)
                if value is not None and getattr(user, field) != value:
                    setattr(user, field, value)
                    changed = True
            if created or reset_passwords:
                user.set_password(password)
                changed = True
            if changed:
                user.save()
            users[user.username] = user
        self.stdout.write(
            self.style.SUCCESS(f"Demo accounts ready: {', '.join(users)}.")
        )
        return users

    # ---------------------------------------------------------------- reset
    def _reset_demo_data(self) -> None:
        simulated_alerts = Alert.objects.filter(events__is_simulated=True).distinct()
        alert_count = simulated_alerts.count()
        simulated_alerts.delete()
        incident_count = Incident.objects.filter(title__startswith=DEMO_PREFIX).count()
        Incident.objects.filter(title__startswith=DEMO_PREFIX).delete()
        event_count = LoginEvent.objects.filter(is_simulated=True).count()
        LoginEvent.objects.filter(is_simulated=True).delete()
        IPIntelligence.objects.filter(source="simulated").delete()
        watch_count = IPWatchlist.objects.filter(reason__startswith=DEMO_PREFIX).count()
        IPWatchlist.objects.filter(reason__startswith=DEMO_PREFIX).delete()
        block_count = IPBlocklist.objects.filter(reason__startswith=DEMO_PREFIX).count()
        IPBlocklist.objects.filter(reason__startswith=DEMO_PREFIX).delete()
        Notification.objects.filter(alert__isnull=True, message__startswith=DEMO_PREFIX).delete()
        for ip in SIMULATED_INTEL:
            clear_ip_cache(ip)
        self.stdout.write(
            self.style.WARNING(
                f"Removed demo data: {event_count} event(s), {alert_count} alert(s), "
                f"{incident_count} incident(s), {watch_count} watchlist and "
                f"{block_count} blocklist entr(ies)."
            )
        )

    # --------------------------------------------------------------- events
    def _record(
        self,
        *,
        username,
        status,
        event_type,
        ip,
        timestamp,
        source_system="web",
        log_source=None,
        failure_reason="",
        user_agent="",
        operating_system="",
        user=None,
    ):
        return record_auth_event(
            username=username,
            status=status,
            event_type=event_type,
            ip_address=ip,
            timestamp=timestamp,
            auth_method="password",
            user_agent=user_agent,
            operating_system=operating_system,
            source_system=source_system,
            log_source=log_source,
            failure_reason=failure_reason,
            is_simulated=True,
            user=user,
            trigger_detection=False,
        )

    def _create_demo_events(self, users: dict[str, User]) -> None:
        rng = random.Random(20240517)
        now = timezone.now().replace(microsecond=0)
        web_source = get_web_log_source()
        linux_source, _ = LogSource.objects.get_or_create(
            name=LINUX_SOURCE_NAME,
            defaults={
                "source_type": SourceType.API,
                "hostname": "demo-web01",
                "is_active": True,
                "health": SourceHealth.HEALTHY,
                "status_message": "Simulated SSH events for the demo dataset.",
            },
        )
        linux_source.health = SourceHealth.HEALTHY
        linux_source.status_message = "Simulated SSH events for the demo dataset."
        linux_source.save(update_fields=["health", "status_message"])

        today = timezone.localdate()
        historical_usernames = ["admin", "analyst", "viewer", "priya.sharma", "rahul.verma"]
        created = 0
        for day_offset in range(1, 15):
            day = today - timedelta(days=day_offset)
            if day.weekday() >= 5:
                continue
            for username in historical_usernames:
                ip = rng.choice(OFFICE_IP_POOL)
                hour = rng.randint(9, 18)
                minute = rng.randint(0, 59)
                user = users.get(username)
                event = self._record(
                    username=username,
                    status=AuthStatus.SUCCESS,
                    event_type=EventType.LOGIN_SUCCESS,
                    ip=ip,
                    timestamp=_local_dt(day, hour, minute),
                    log_source=web_source,
                    user_agent=(
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                        "(KHTML, like Gecko) Chrome/126.0 Safari/537.36"
                    ),
                    operating_system="Windows",
                    user=user,
                )
                created += int(bool(event))
                if rng.random() < 0.25:
                    event = self._record(
                        username=username,
                        status=AuthStatus.FAILURE,
                        event_type=EventType.LOGIN_FAILED,
                        ip=ip,
                        timestamp=_local_dt(day, hour, minute) + timedelta(seconds=25),
                        log_source=web_source,
                        failure_reason="Password incorrect",
                        user_agent=(
                            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                            "(KHTML, like Gecko) Chrome/126.0 Safari/537.36"
                        ),
                        operating_system="Windows",
                        user=user,
                    )
                    created += int(bool(event))

        # A benign but noisy automation account, useful for the charts.
        for index in range(22):
            event = self._record(
                username="viewer",
                status=AuthStatus.SUCCESS,
                event_type=EventType.LOGIN_SUCCESS,
                ip="10.20.30.31",
                timestamp=now - timedelta(minutes=55) + timedelta(minutes=index * 2),
                log_source=web_source,
                user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15",
                operating_system="macOS",
                user=users.get("viewer"),
            )
            created += int(bool(event))

        # Off-hours login used to demonstrate the working-hours rule.
        local_now = timezone.localtime(now)
        off_hours = local_now.replace(hour=2, minute=30, second=0, microsecond=0)
        if off_hours >= local_now:
            off_hours -= timedelta(days=1)
        event = self._record(
            username="rahul.verma",
            status=AuthStatus.SUCCESS,
            event_type=EventType.LOGIN_SUCCESS,
            ip="10.20.30.22",
            timestamp=off_hours,
            log_source=web_source,
            user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            operating_system="Windows",
            user=users.get("rahul.verma"),
        )
        created += int(bool(event))

        # --- Attack scenario: brute force from one IP ----------------------
        attack_ip = "198.51.100.23"
        base = now - timedelta(minutes=5)
        targets = [
            ("admin", 9),
            ("analyst", 1),
            ("viewer", 1),
            ("root", 1),
            ("deploy", 1),
            ("test", 1),
        ]
        step = 0
        for username, attempts in targets:
            for _ in range(attempts):
                event = self._record(
                    username=username,
                    status=AuthStatus.FAILURE,
                    event_type=EventType.SSH_FAILURE,
                    ip=attack_ip,
                    timestamp=base + timedelta(seconds=step * 18),
                    source_system="linux",
                    log_source=linux_source,
                    failure_reason="Failed SSH password authentication",
                    user=users.get(username),
                )
                created += int(bool(event))
                step += 1

        # --- Password spraying from a second IP ----------------------------
        spray_ip = "198.51.100.77"
        spray_start = now - timedelta(minutes=9)
        for index, username in enumerate(
            ["alice", "bob", "carol", "dave", "erin", "frank"]
        ):
            event = self._record(
                username=username,
                status=AuthStatus.FAILURE,
                event_type=EventType.SSH_FAILURE,
                ip=spray_ip,
                timestamp=spray_start + timedelta(seconds=index * 45),
                source_system="linux",
                log_source=linux_source,
                failure_reason="Failed SSH password authentication",
            )
            created += int(bool(event))

        # --- Success after failures (possible takeover) --------------------
        takeover_ip = "203.0.113.55"
        takeover_start = now - timedelta(minutes=7)
        for index in range(6):
            event = self._record(
                username="srv-admin",
                status=AuthStatus.FAILURE,
                event_type=EventType.SSH_FAILURE,
                ip=takeover_ip,
                timestamp=takeover_start + timedelta(seconds=index * 30),
                source_system="linux",
                log_source=linux_source,
                failure_reason="Failed SSH password authentication",
            )
            created += int(bool(event))
        event = self._record(
            username="srv-admin",
            status=AuthStatus.SUCCESS,
            event_type=EventType.SSH_SUCCESS,
            ip=takeover_ip,
            timestamp=now - timedelta(minutes=2),
            source_system="linux",
            log_source=linux_source,
        )
        created += int(bool(event))

        # --- Rapid attempts inside a one-minute window ---------------------
        rapid_ip = "198.51.100.150"
        for index in range(8):
            event = self._record(
                username=["operator", "backup", "monitor"][index % 3],
                status=AuthStatus.FAILURE,
                event_type=EventType.SSH_FAILURE,
                ip=rapid_ip,
                timestamp=now - timedelta(seconds=55 - index * 6),
                source_system="linux",
                log_source=linux_source,
                failure_reason="Failed SSH password authentication",
            )
            created += int(bool(event))

        # --- Activity from an application-blocked IP -----------------------
        event = self._record(
            username="admin",
            status=AuthStatus.FAILURE,
            event_type=EventType.LOGIN_FAILED,
            ip="203.0.113.99",
            timestamp=now - timedelta(minutes=11),
            log_source=web_source,
            failure_reason="Password incorrect",
            user=users.get("admin"),
        )
        created += int(bool(event))

        # --- New-country logins for a travelling user ----------------------
        event = self._record(
            username="priya.sharma",
            status=AuthStatus.SUCCESS,
            event_type=EventType.LOGIN_SUCCESS,
            ip="203.0.113.20",
            timestamp=now - timedelta(minutes=6),
            log_source=web_source,
            user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
            operating_system="macOS",
            user=users.get("priya.sharma"),
        )
        created += int(bool(event))
        event = self._record(
            username="priya.sharma",
            status=AuthStatus.SUCCESS,
            event_type=EventType.LOGIN_SUCCESS,
            ip="203.0.113.21",
            timestamp=now - timedelta(minutes=3),
            log_source=web_source,
            user_agent="Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X)",
            operating_system="iOS",
            user=users.get("priya.sharma"),
        )
        created += int(bool(event))

        self.stdout.write(
            self.style.SUCCESS(f"Created {created} simulated login event(s).")
        )

    # ------------------------------------------------------------------ intel
    def _create_ip_intelligence(self) -> None:
        now = timezone.now()
        for ip, (country, code, city, isp) in SIMULATED_INTEL.items():
            IPIntelligence.objects.update_or_create(
                ip=ip,
                defaults={
                    "is_public": True,
                    "country": country,
                    "country_code": code,
                    "region": "",
                    "city": city,
                    "isp": isp,
                    "org": f"{isp} (demonstration data)",
                    "asn": "AS-DEMO",
                    "source": "simulated",
                    "success": True,
                    "note": (
                        "Simulated geolocation for the demonstration dataset. The address "
                        "belongs to a documentation range and is not attributed to a real host."
                    ),
                    "looked_up_at": now,
                },
            )
        for ip in OFFICE_IPS:
            IPIntelligence.objects.update_or_create(
                ip=ip,
                defaults={
                    "is_public": False,
                    "success": False,
                    "source": "local",
                    "note": "Private corporate address. External lookup skipped.",
                    "looked_up_at": now,
                },
            )

    def _create_watch_and_block_entries(self, users: dict[str, User]) -> None:
        analyst = users.get("analyst")
        admin = users.get("admin")
        IPWatchlist.objects.update_or_create(
            ip="198.51.100.77",
            defaults={
                "description": "Password spraying source",
                "reason": (
                    f"{DEMO_PREFIX} Address attempted one password per account across "
                    "several usernames."
                ),
                "added_by": analyst,
                "is_active": True,
            },
        )
        IPBlocklist.objects.update_or_create(
            ip="203.0.113.99",
            defaults={
                "reason": (
                    f"{DEMO_PREFIX} Repeated failures against administrative accounts; "
                    "blocked at the application level."
                ),
                "added_by": admin,
                "is_active": True,
                "unblocked_at": None,
                "unblocked_by": None,
            },
        )
        for ip in ("198.51.100.77", "203.0.113.99"):
            clear_ip_cache(ip)

    # ------------------------------------------------------------- detection
    def _run_detection(self) -> None:
        now = timezone.now()
        local_now = timezone.localtime(now)
        # Evaluate the deliberately off-hours event at its own point in time so
        # the working-hours rule can demonstrate an alert at any time of day.
        off_hours = local_now.replace(hour=2, minute=31, second=0, microsecond=0)
        if off_hours >= local_now:
            off_hours -= timedelta(days=1)
        off_result = run_detection(now=off_hours)
        live_result = run_detection(now=now)
        created = off_result["alerts_created"] + live_result["alerts_created"]
        updated = off_result["alerts_updated"] + live_result["alerts_updated"]
        self.stdout.write(
            self.style.SUCCESS(
                f"Detection: {created} alert(s) created, {updated} updated."
            )
        )

    # ------------------------------------------------------------- incidents
    def _create_incidents(self, users: dict[str, User]) -> None:
        admin = users.get("admin")
        analyst = users.get("analyst")
        critical = (
            Alert.objects.filter(severity=RiskLevel.CRITICAL)
            .order_by("-last_detected")
            .first()
        )
        if critical and not Incident.objects.filter(
            title__startswith=f"{DEMO_PREFIX} Possible account takeover"
        ).exists():
            incident = create_incident(
                title=f"{DEMO_PREFIX} Possible account takeover after SSH credential attack",
                description=(
                    "A burst of SSH failures against the srv-admin account from "
                    f"{critical.source_ip or 'a hostile address'} was followed by a "
                    "successful authentication. Treat as a suspected credential attack."
                ),
                severity=RiskLevel.CRITICAL,
                created_by=admin,
                assigned_to=analyst,
                source_ip=critical.source_ip,
                username=critical.username,
                alerts=[critical],
                events=list(critical.events.all()[:50]),
            )
            incident.status = IncidentStatus.IN_PROGRESS
            incident.save(update_fields=["status"])
            add_timeline(
                incident,
                analyst,
                "Investigation started",
                "SSH source blocked at the application level; credential rotation requested.",
            )
            IncidentNote.objects.create(
                incident=incident,
                author=analyst,
                note=(
                    "Reviewed all events from the source IP. The account authenticated once "
                    "after repeated failures. Password reset and session revocation requested."
                ),
            )
            set_alert_status(
                critical,
                "ACKNOWLEDGED",
                analyst,
                "Escalated to incident response. Source IP under investigation.",
            )

        low_alert = Alert.objects.filter(detection_type="NEW_IP").order_by("-last_detected").first()
        if low_alert and not Incident.objects.filter(
            title__startswith=f"{DEMO_PREFIX} Unusual login location"
        ).exists():
            incident = create_incident(
                title=f"{DEMO_PREFIX} Unusual login location for priya.sharma",
                description=(
                    "Two successful logins from different countries within a few minutes. "
                    "Likely explained by a corporate VPN exit node."
                ),
                severity=RiskLevel.LOW,
                created_by=analyst,
                assigned_to=analyst,
                source_ip=low_alert.source_ip,
                username=low_alert.username,
                alerts=[low_alert],
                events=list(low_alert.events.all()[:20]),
            )
            change_status(
                incident,
                IncidentStatus.RESOLVED,
                analyst,
                "Confirmed as an approved corporate VPN exit. No compromise identified.",
            )
            incident.resolution_summary = (
                "Verified with the user and the network team that both addresses are "
                "approved VPN egress points. Closed as a false positive."
            )
            incident.save(update_fields=["resolution_summary"])
            IncidentNote.objects.create(
                incident=incident,
                author=analyst,
                note="Validation completed with the account owner and network operations.",
            )
            set_alert_status(
                low_alert,
                "FALSE_POSITIVE",
                analyst,
                "Confirmed approved VPN egress; no action required.",
            )

    # ----------------------------------------------------------------- audit
    def _create_demo_audit(self, users: dict[str, User]) -> None:
        if AuditLog.objects.filter(description__startswith=DEMO_PREFIX).exists():
            return
        admin = users.get("admin")
        analyst = users.get("analyst")
        log_audit(
            actor=admin,
            action=AuditAction.SETTINGS_UPDATED,
            description=f"{DEMO_PREFIX} Security settings verified for the demo dataset.",
            target_type="SecuritySettings",
            target_id="1",
            metadata={"source": "seed_demo"},
        )
        log_audit(
            actor=analyst,
            action=AuditAction.WATCHLIST_ADD,
            description=f"{DEMO_PREFIX} 198.51.100.77 added to the watchlist.",
            target_type="IPWatchlist",
            target_id="198.51.100.77",
            metadata={"ip": "198.51.100.77"},
        )
        log_audit(
            actor=admin,
            action=AuditAction.BLOCKLIST_ADD,
            description=f"{DEMO_PREFIX} 203.0.113.99 blocked at the application level.",
            target_type="IPBlocklist",
            target_id="203.0.113.99",
            metadata={"ip": "203.0.113.99"},
        )

    # --------------------------------------------------------------- sources
    def _update_sources(self) -> None:
        now = timezone.now()
        for source in LogSource.objects.all():
            source.events_ingested = LoginEvent.objects.filter(log_source=source).count()
            latest = (
                LoginEvent.objects.filter(log_source=source)
                .order_by("-timestamp")
                .values_list("timestamp", flat=True)
                .first()
            )
            source.last_event_at = latest
            source.last_checked_at = now
            if source.events_ingested and source.health != SourceHealth.DISABLED:
                source.health = SourceHealth.HEALTHY
            source.save(
                update_fields=[
                    "events_ingested",
                    "last_event_at",
                    "last_checked_at",
                    "health",
                ]
            )

    def _print_summary(self) -> None:
        counts = {
            "users": User.objects.count(),
            "events": LoginEvent.objects.count(),
            "simulated": LoginEvent.objects.filter(is_simulated=True).count(),
            "alerts": Alert.objects.count(),
            "incidents": Incident.objects.count(),
            "ips": IPIntelligence.objects.filter(success=True).count(),
        }
        self.stdout.write(
            self.style.SUCCESS(
                "Demo dataset ready: {users} user(s), {events} event(s) "
                "({simulated} simulated), {alerts} alert(s), {incidents} incident(s), "
                "{ips} enriched IP(s).".format(**counts)
            )
        )
        self.stdout.write("")
        self.stdout.write(self.style.SUCCESS("Demo credentials"))
        for definition in DEMO_USERS:
            self.stdout.write(
                f"  {definition['role']:<8} {definition['username']:<14} "
                f"{definition['password']}"
            )
        self.stdout.write("")
        self.stdout.write(
            "Start the server with: python manage.py runserver  "
            "then open http://127.0.0.1:8000/"
        )
