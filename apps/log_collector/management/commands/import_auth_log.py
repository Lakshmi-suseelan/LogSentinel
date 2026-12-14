"""Import a Linux auth.log / journal export through the same parser as the collector."""
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError

from apps.log_collector.services import import_sample_file
from apps.detection.services import run_detection


class Command(BaseCommand):
    help = "Import a local auth.log or journalctl export file into the monitored event store."

    def add_arguments(self, parser):
        parser.add_argument("path", help="Path to the auth log / sample log file")
        parser.add_argument(
            "--source",
            default="",
            help="Display name for the log source (defaults to the filename)",
        )
        parser.add_argument(
            "--real",
            action="store_true",
            help="Mark events as genuinely collected rather than simulated demo data",
        )
        parser.add_argument(
            "--no-detection",
            action="store_true",
            help="Skip the detection scan after import",
        )

    def handle(self, *args, **options):
        path = Path(options["path"])
        if not path.exists():
            raise CommandError(f"File not found: {path}")
        try:
            stats = import_sample_file(
                str(path),
                source_name=options["source"] or None,
                is_simulated=not options["real"],
            )
        except (OSError, ValueError) as exc:
            raise CommandError(str(exc))
        self.stdout.write(
            self.style.SUCCESS(
                f"Imported {stats['created']} event(s), {stats['duplicates']} duplicate(s), "
                f"{stats['unparsed_lines']} unparsed line(s) from {stats['source'].name}."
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
