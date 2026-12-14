"""Log source management, parsing/ingestion and incremental file reading."""
from __future__ import annotations

import logging
from pathlib import Path

from django.utils import timezone

from apps.monitoring.models import LoginEvent
from apps.monitoring.services import WEB_SOURCE_NAME, record_auth_event
from apps.settings_manager.services import get_security_settings
from apps.utils import hash_terms

from .models import LogSource, SourceHealth, SourceType
from .parsers import parse_auth_log_line

logger = logging.getLogger(__name__)


def ensure_default_sources() -> None:
    LogSource.objects.get_or_create(
        name=WEB_SOURCE_NAME,
        defaults={
            "source_type": SourceType.WEB,
            "hostname": "localhost",
            "is_active": True,
            "health": SourceHealth.HEALTHY,
            "status_message": "Django authentication signal listener is active.",
        },
    )


def ingest_events(parsed_events, *, log_source: LogSource | None, is_simulated: bool = False):
    """Store parsed events, de-duplicating and risk scoring each new one.

    Returns a dict with created, duplicate, skipped counts.
    """
    created = 0
    duplicates = 0
    skipped = 0
    latest = None

    for item in parsed_events:
        username = (item.get("username") or "unknown").strip()[:150]
        ip = item.get("ip_address")
        timestamp = item.get("timestamp")
        if not timestamp:
            skipped += 1
            continue
        raw_line = item.get("raw_line", "")
        hostname = item.get("hostname", "")
        extra = hash_terms(hostname, log_source.name if log_source else "", length=16)
        dedup = hash_terms(
            item.get("source_system", "linux"),
            ip,
            username,
            timestamp.isoformat(),
            item.get("event_type"),
            raw_line[:400],
            extra,
        )
        event = record_auth_event(
            username=username,
            status=item.get("status", "FAILURE"),
            event_type=item.get("event_type", "SSH_FAILURE"),
            ip_address=ip,
            timestamp=timestamp,
            auth_method=item.get("auth_method", "password"),
            source_system=item.get("source_system", "linux"),
            log_source=log_source,
            failure_reason=item.get("failure_reason", ""),
            raw_line=raw_line,
            is_simulated=is_simulated,
            dedup_hash=dedup,
            trigger_detection=False,
        )
        if event is None:
            duplicates += 1
        else:
            created += 1
            latest = event.timestamp if latest is None else max(latest, event.timestamp)

    if log_source:
        log_source.events_ingested = LoginEvent.objects.filter(
            log_source=log_source
        ).count()
        log_source.last_ingested_at = timezone.now()
        log_source.last_checked_at = timezone.now()
        if latest:
            log_source.last_event_at = latest
        log_source.health = SourceHealth.HEALTHY
        log_source.status_message = (
            f"Last run: {created} created, {duplicates} duplicate, {skipped} skipped."
        )
        log_source.save()
    return {"created": created, "duplicates": duplicates, "skipped": skipped}


def import_log_text(
    text: str,
    *,
    source_name: str,
    source_type: str = SourceType.SAMPLE,
    hostname: str = "",
    is_simulated: bool = True,
    user=None,
):
    from .parsers import parse_lines

    log_source, _ = LogSource.objects.get_or_create(
        name=source_name,
        defaults={
            "source_type": source_type,
            "hostname": hostname or "local-file",
            "is_active": True,
            "created_by": user,
        },
    )
    events, skipped_lines = parse_lines(text.splitlines())
    stats = ingest_events(events, log_source=log_source, is_simulated=is_simulated)
    stats["unparsed_lines"] = skipped_lines
    stats["source"] = log_source
    return stats


def import_sample_file(path: str, *, source_name: str | None = None, user=None, is_simulated=True):
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(path)
    if p.stat().st_size > 10 * 1024 * 1024:
        raise ValueError("Log file is larger than the 10 MB sample import limit.")
    text = p.read_text(encoding="utf-8", errors="replace")
    return import_log_text(
        text,
        source_name=source_name or f"Sample: {p.name}",
        hostname=p.name,
        is_simulated=is_simulated,
        user=user,
    )


def _read_new_complete_lines(source: LogSource, max_lines: int):
    path = Path(source.path)
    stat = path.stat()
    if stat.st_size < source.last_position:
        source.last_position = 0
        source.status_message = "Log rotation detected; reading from the beginning."
    start = source.last_position
    if stat.st_size == start:
        return [], start, stat

    with path.open("rb") as handle:
        handle.seek(start)
        data = handle.read()
    raw_lines = data.splitlines(keepends=True)
    complete = []
    consumed = 0
    for raw in raw_lines:
        if not raw.endswith(b"\n"):
            break
        if len(complete) >= max_lines:
            break
        complete.append(raw.decode("utf-8", errors="replace"))
        consumed += len(raw)
    return complete, start + consumed, stat


def read_auth_log(source: LogSource, max_lines: int = 5000):
    """Incrementally read a local auth log file and ingest new lines.

    Handles missing files, permission errors and rotation without raising, so a
    scheduled collector can keep running and the health page explains failures.
    """
    if not source.path:
        source.health = SourceHealth.ERROR
        source.status_message = "No file path configured for this source."
        source.last_checked_at = timezone.now()
        source.save()
        return {"created": 0, "error": source.status_message}

    path = Path(source.path)
    try:
        complete_lines, new_position, stat = _read_new_complete_lines(source, max_lines)
    except FileNotFoundError:
        source.health = SourceHealth.MISSING
        source.status_message = f"File not found: {source.path}"
        source.last_checked_at = timezone.now()
        source.save()
        return {"created": 0, "error": source.status_message}
    except PermissionError:
        source.health = SourceHealth.PERMISSION_ERROR
        source.status_message = (
            "Permission denied. Grant the Django service account read access to the log "
            "(for example via a dedicated group or a copy with safe permissions)."
        )
        source.last_checked_at = timezone.now()
        source.save()
        return {"created": 0, "error": source.status_message}
    except OSError as exc:
        source.health = SourceHealth.ERROR
        source.status_message = f"Could not read log: {exc}"[:500]
        source.last_checked_at = timezone.now()
        source.save()
        return {"created": 0, "error": source.status_message}

    source.last_size = stat.st_size
    parsed = [event for event in (parse_auth_log_line(line) for line in complete_lines) if event]
    stats = ingest_events(parsed, log_source=source, is_simulated=False)
    skipped_lines = len(complete_lines) - len(parsed)
    source.last_position = new_position
    if not complete_lines:
        source.last_checked_at = timezone.now()
        source.status_message = "No new complete lines."
        source.save()
    else:
        source.status_message = (
            f"Read {len(complete_lines)} line(s): {stats['created']} new event(s), "
            f"{stats['duplicates']} duplicate(s), {skipped_lines} non-auth/unknown line(s)."
        )
        source.save()
    stats["lines_read"] = len(complete_lines)
    stats["source"] = source
    return stats


def collect_all_local_sources():
    results = []
    for source in LogSource.objects.filter(is_active=True).exclude(path=""):
        if source.source_type in {SourceType.LINUX_AUTH, SourceType.SAMPLE}:
            results.append((source, read_auth_log(source)))
    return results


def ingest_remote_lines(
    *, lines: list[str], source_name: str, hostname: str = "", max_lines: int = 2000
) -> dict:
    cfg = get_security_settings()
    if not cfg.ingest_enabled:
        raise PermissionError("Log ingestion is disabled in Security Settings.")
    if len(lines) > max_lines:
        raise ValueError(f"Too many lines (limit {max_lines}).")

    source, _ = LogSource.objects.get_or_create(
        name=source_name or "Linux Collector",
        defaults={
            "source_type": SourceType.API,
            "hostname": hostname,
            "is_active": True,
            "status_message": "Remote collector ingestion endpoint.",
        },
    )
    parsed = [event for event in (parse_auth_log_line(line) for line in lines) if event]
    stats = ingest_events(parsed, log_source=source, is_simulated=False)
    source.hostname = hostname or source.hostname
    source.last_checked_at = timezone.now()
    source.save()
    stats["unparsed_lines"] = len(lines) - len(parsed)
    return stats
