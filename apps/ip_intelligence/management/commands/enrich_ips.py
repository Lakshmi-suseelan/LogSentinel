"""Enrich observed source IP addresses with cached geolocation data."""
from django.core.management.base import BaseCommand

from apps.ip_intelligence.models import IPIntelligence
from apps.ip_intelligence.services import lookup_ip
from apps.monitoring.models import LoginEvent
from apps.utils import is_public_ip


class Command(BaseCommand):
    help = "Look up geolocation/ownership for source IPs seen in login events."

    def add_arguments(self, parser):
        parser.add_argument(
            "--limit",
            type=int,
            default=50,
            help="Maximum number of addresses to look up in this run (default 50).",
        )
        parser.add_argument(
            "--force",
            action="store_true",
            help="Refresh addresses whose cached result is still inside the 7-day TTL.",
        )
        parser.add_argument(
            "--include-private",
            action="store_true",
            help="Also cache a local 'private/reserved' record for non-public addresses.",
        )

    def handle(self, *args, **options):
        addresses = list(
            LoginEvent.objects.exclude(ip_address__isnull=True)
            .values_list("ip_address", flat=True)
            .distinct()
        )
        addresses = [ip for ip in addresses if ip]
        public = [ip for ip in addresses if is_public_ip(ip)]
        private = [ip for ip in addresses if not is_public_ip(ip)]
        targets = public if not options["include_private"] else public + private
        targets = targets[: max(0, options["limit"])]
        if not targets:
            self.stdout.write(
                self.style.WARNING(
                    "No eligible addresses to enrich. Use --include-private for local ranges."
                )
            )
            return

        looked_up = 0
        succeeded = 0
        failed = 0
        for ip in targets:
            try:
                intel = lookup_ip(ip, force=options["force"])
            except Exception as exc:  # pragma: no cover - defensive for scheduled runs
                self.stderr.write(self.style.ERROR(f"{ip}: {exc}"))
                failed += 1
                continue
            looked_up += 1
            if intel.success:
                succeeded += 1
                self.stdout.write(
                    self.style.SUCCESS(
                        f"{ip}: {intel.display_location} ({intel.source})"
                    )
                )
            else:
                failed += 1
                self.stdout.write(self.style.WARNING(f"{ip}: {intel.note or 'no data'}"))

        cached = IPIntelligence.objects.filter(success=True).count()
        self.stdout.write(
            self.style.SUCCESS(
                f"Processed {looked_up} address(es): {succeeded} enriched, {failed} without "
                f"data. {cached} successful intelligence record(s) cached in total."
            )
        )
