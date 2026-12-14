"""Incrementally collect every local log source (run from cron/Task Scheduler)."""
from django.core.management.base import BaseCommand

from apps.log_collector.services import collect_all_local_sources
from apps.detection.services import run_detection


class Command(BaseCommand):
    help = "Read new lines from all configured local auth log sources and run detection."

    def add_arguments(self, parser):
        parser.add_argument(
            "--no-detection", action="store_true", help="Skip the detection scan"
        )

    def handle(self, *args, **options):
        results = collect_all_local_sources()
        if not results:
            self.stdout.write(
                self.style.WARNING(
                    "No local log sources configured. Add a source or use the Linux collector API."
                )
            )
            return
        for source, result in results:
            if result.get("error"):
                self.stdout.write(self.style.ERROR(f"{source.name}: {result['error']}"))
            else:
                self.stdout.write(
                    self.style.SUCCESS(
                        f"{source.name}: {result.get('created', 0)} new event(s), "
                        f"{result.get('duplicates', 0)} duplicate(s)."
                    )
                )
        if not options["no_detection"]:
            result = run_detection()
            self.stdout.write(
                self.style.SUCCESS(
                    f"Detection: {result['alerts_created']} alert(s) created, "
                    f"{result['alerts_updated']} updated."
                )
            )
