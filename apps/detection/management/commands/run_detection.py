"""Run the rule-based detection engine from the command line (cron/Task Scheduler friendly)."""
from django.core.management.base import BaseCommand
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from apps.detection.services import run_detection


class Command(BaseCommand):
    help = "Evaluate every enabled detection rule against stored login events."

    def add_arguments(self, parser):
        parser.add_argument(
            "--as-of",
            default="",
            help="Evaluate rules as if the current time were this ISO-8601 timestamp.",
        )

    def handle(self, *args, **options):
        now = None
        if options["as_of"]:
            now = parse_datetime(options["as_of"])
            if now is None:
                self.stderr.write(self.style.ERROR("Invalid --as-of timestamp."))
                return
            if timezone.is_naive(now):
                now = timezone.make_aware(now, timezone.get_current_timezone())
        result = run_detection(now=now)
        if result.get("skipped"):
            self.stdout.write(
                self.style.WARNING(
                    "Detection skipped because monitoring is disabled in Security Settings."
                )
            )
            return
        self.stdout.write(
            self.style.SUCCESS(
                f"Detection complete: {result['rules_run']} rule(s) run, "
                f"{result['alerts_created']} alert(s) created, "
                f"{result['alerts_updated']} updated, {result['errors']} error(s)."
            )
        )
