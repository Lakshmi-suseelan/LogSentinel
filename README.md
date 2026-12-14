# Sentinel SOC — Login Activity Monitoring & Threat Detection System

A self-contained Django 5 cybersecurity web application for monitoring authentication
activity, detecting credential attacks, triaging alerts, managing incidents and producing
security reports. The interface is a dark, responsive SOC dashboard built with Django
templates, Bootstrap 5 and Chart.js. No Docker, Kubernetes, cloud services, Node.js or paid
APIs are required.

---

## Table of contents

1. [Feature overview](#feature-overview)
2. [Technology stack](#technology-stack)
3. [Quick start](#quick-start)
4. [Demo accounts](#demo-accounts)
5. [Screens and capabilities](#screens-and-capabilities)
6. [Architecture](#architecture)
7. [Detection rules](#detection-rules)
8. [Log collection](#log-collection)
9. [Management commands](#management-commands)
10. [Configuration reference](#configuration-reference)
11. [Reports and exports](#reports-and-exports)
12. [Testing](#testing)
13. [Security notes](#security-notes)
14. [Production checklist](#production-checklist)
15. [Limitations](#limitations)
16. [Troubleshooting](#troubleshooting)

---

## Feature overview

- Username/password authentication with hashed passwords, CSRF protection, login rate
  limiting, idle-session timeout and a deny-by-default login middleware.
- Three roles — **Administrator**, **Security Analyst** and **Viewer** — enforced on every
  view and action.
- Records real Django login successes, failures and logouts as normalized events without
  ever storing credentials.
- Imports Linux `/var/log/auth.log` and `journalctl` output using defensive SSH/PAM parsers,
  with incremental file offsets, rotation handling, duplicate suppression and source health.
- Twelve configurable detection rules for brute force, password spraying, credential
  stuffing, impossible travel, off-hours access, watchlisted/blocklisted IP activity and more.
- Alert deduplication with a configurable cooldown, severity escalation, investigation notes,
  status workflow and in-app notifications (optional email for high/critical alerts).
- Incident management with assignments, status changes, timeline entries, notes and linked
  alerts/events.
- IP intelligence: cached geolocation/ownership data from the free `ip-api.com` service,
  plus application-level watchlists and blocklists. **No firewall rules are modified.**
- Explainable per-event risk scoring (0–100) with human-readable reasons.
- CSV and dependency-free PDF reports, CSV activity export, audit logging of administrative
  actions, and a demo dataset generator with clearly flagged simulated data.

---

## Technology stack

| Layer | Choice |
| --- | --- |
| Framework | Django 5.2 |
| Language | Python 3.11+ |
| Database | SQLite by default; MySQL supported through environment variables |
| Front end | Django templates, Bootstrap 5.3.3, Chart.js 4.4.3 (both vendored locally) |
| PDF export | Custom minimal PDF writer (no extra dependency) |
| Geolocation | Free `ip-api.com` endpoint via Python `urllib` |
| Configuration | `django-dotenv`-style loading through `python-dotenv` and a `.env` file |

The only Python dependencies are `Django` and `python-dotenv` (see `requirements.txt`).

---

## Quick start

### 1. Requirements

- Python 3.11 or newer
- Windows, Linux or macOS
- No external database is required for the default setup

### 2. Install

```powershell
cd "C:\Users\Lakshmi\Downloads\login activity monitoring\login_monitor"

python -m venv .venv
.\.venv\Scripts\Activate.ps1        # Windows PowerShell
# source .venv/bin/activate         # Linux / macOS

pip install -r requirements.txt
```

If PowerShell blocks activation, run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

### 3. Configure

The application runs with safe development defaults without a `.env` file. To customise it:

```powershell
Copy-Item .env.example .env
```

At minimum, set a strong `DJANGO_SECRET_KEY` and, if you plan to use the Linux collector,
a strong `SECURITY_INGEST_TOKEN`.

### 4. Prepare the database

The repository includes a migrated, demo-populated `db.sqlite3`. To build a fresh database:

```powershell
python manage.py migrate
python manage.py seed_demo --reset
```

`migrate` automatically creates the singleton security settings, the default detection
rules and the built-in "Django Web Application" log source.

### 5. Run

```powershell
python manage.py runserver
```

Open **http://127.0.0.1:8000/** and sign in with a demo account below.

### 6. Verify the installation (optional)

```powershell
python manage.py check
python manage.py test apps
```

---

## Demo accounts

These accounts are created by `seed_demo` and are intended **for local demonstration only**.
Change or remove them before exposing the application to any network.

| Role | Username | Password | Capabilities |
| --- | --- | --- | --- |
| Administrator | `admin` | `Admin@12345` | Full access: settings, rules, users, audit logs, blocklists, all analyst actions |
| Security Analyst | `analyst` | `Analyst@12345` | Triage alerts, manage incidents, watch/block IPs, run scans, collect logs, reports |
| Viewer | `viewer` | `Viewer@12345` | Read-only dashboards, activity, alerts, incidents, IP intelligence and reports |
| Viewer | `priya.sharma` | `Priya@12345` | Read-only demonstration account |
| Viewer | `rahul.verma` | `Rahul@12345` | Read-only demonstration account |

Role summary:

- **Administrator** — everything, including Security Settings, Detection Rules, User
  Management, Audit Logs and Log Source configuration.
- **Security Analyst** — read access to all monitoring pages plus alert status/notes, incident
  workflow, IP watchlist/blocklist changes, detection scans, log collection and report exports.
- **Viewer** — read-only access to dashboards, login activity, analytics, alerts, incidents,
  IP intelligence, watchlists, blocklists and reports. Mutating actions return HTTP 403.

---

## Screens and capabilities

All pages are reachable from the sidebar:

| Page | URL | Purpose |
| --- | --- | --- |
| Security Overview | `/` | KPI cards, login trend, severity mix, top source IPs, recent alerts and incidents |
| Login Activity | `/activity/` | Searchable/filterable event table, CSV export, per-event detail and risk reasons |
| Security Analytics | `/analytics/` | Failure/success trends, targeted accounts, source analysis and risk distribution |
| Threat Detection | `/detection/` | Rule catalogue with thresholds, enabled state and a manual scan action |
| IP Intelligence | `/ip-intelligence/` | Observed IPs with cached location data, watch/block controls and drill-down |
| Security Alerts | `/alerts/` | Severity/status filters, shared alert detail, notes, status workflow, incident escalation |
| Incident Management | `/incidents/` | Open/track incidents, assignment, status, notes and a chronological timeline |
| IP Watchlist | `/ip-intelligence/watchlist/` | Addresses monitored for any authentication activity |
| IP Blocklist | `/ip-intelligence/blocklist/` | Application-level HTTP blocks with audit trail and unblock action |
| Reports | `/reports/` | Nine date-ranged reports with on-screen tables and CSV/PDF downloads |
| Log Sources | `/log-sources/` | Source health, local log paths, sample import, collection and enable/disable |
| User Management | `/accounts/users/` | Administrator-only account creation, editing, password set and activation |
| Audit Logs | `/audit/` | Administrator-only trail of authentication and administrative changes |
| Settings | `/settings/` | Thresholds, off-hours window, risk weights, rate limits, GeoIP, email and ingest controls |

Also included: profile editing, password change, password reset flow, notification centre,
global top-bar search, pagination, friendly 403/404/500 pages and a health endpoint at
`/health/`.

---

## Architecture

```
Browser
  │
  ├── Django middleware
  │     ├── Security / Session / CSRF / Authentication
  │     ├── IdleSessionTimeoutMiddleware
  │     ├── IPBlockMiddleware            → HTTP 403 for application-blocked IPs
  │     └── LoginRequiredMiddleware      → deny-by-default page protection
  │
  ├── apps/accounts          custom User, roles, login throttling, profile, user admin
  ├── apps/dashboard         KPIs, charts, analytics, health check, error handlers
  ├── apps/monitoring        LoginEvent model, event search/filter/export, web auth signals
  ├── apps/log_collector     parsers, incremental file reader, upload/API ingestion, health
  ├── apps/detection         DetectionRule model, rule handlers, risk scoring, manual scans
  ├── apps/alerts            Alert/Note/Notification models, dedupe, cooldown, email hooks
  ├── apps/incidents         incident workflow, assignment, timeline and notes
  ├── apps/ip_intelligence   cached GeoIP, watchlist, blocklist, enrichment
  ├── apps/reports           report builders, CSV export, dependency-free PDF writer
  ├── apps/settings_manager  singleton SecuritySettings, post-migrate seeding
  └── apps/audit             AuditLog model and helper service
  │
  ├── templates/             Bootstrap-based dark SOC UI
  ├── static/                soc.css, app.js, vendored Bootstrap and Chart.js
  ├── scripts/               Linux collector, sample log generator
  └── samples/               generated example auth log
```

### Event flow

1. **Collection** — Django auth signals, a local auth-log reader or the remote collector API
   produce parsed authentication records.
2. **Normalization and deduplication** — `record_auth_event()` normalizes the IP and builds a
   deterministic `dedup_hash`, so importing the same line twice is a no-op.
3. **Risk scoring** — `evaluate_event_risk()` produces a 0–100 score and stores explicit
   reasons (new IP, off-hours, recent failures, watchlist/blocklist, country change).
4. **Detection** — `run_detection()` evaluates every enabled rule over the configured window.
   Alerts are deduplicated by rule + subject and refreshed inside the cooldown window.
5. **Response** — analysts acknowledge/investigate alerts, add notes, escalate to incidents,
   watch or block source addresses, and export reports.
6. **Audit** — administrative actions and report exports are recorded in `AuditLog`.

### Important models

- `accounts.User` — custom user with `role`, profile fields and role helper properties.
- `monitoring.LoginEvent` — the normalized authentication event store.
- `log_collector.LogSource` — source configuration, offset, health and counters.
- `detection.DetectionRule` — administrator-tunable rule thresholds and cooldowns.
- `alerts.Alert` / `AlertNote` / `Notification` — deduplicated alerting workflow.
- `incidents.Incident` / `IncidentTimeline` / `IncidentNote` — incident response record.
- `ip_intelligence.IPIntelligence` / `IPWatchlist` / `IPBlocklist` — enrichment and policy.
- `settings_manager.SecuritySettings` — singleton configuration row (`pk=1`).
- `audit.AuditLog` — append-only administrative audit trail.

---

## Detection rules

Default rules are seeded by migration and can be tuned in **Settings → Detection Rules**.
Changing a rule takes effect on the next scan; no restart is required.

| Rule key | Detects | Default threshold / window | Severity |
| --- | --- | --- | --- |
| `BRUTE_FORCE_IP` | Many failures from one IP | 10 failures / 5 min | HIGH (CRITICAL at 2×) |
| `BRUTE_FORCE_USER` | Many failures against one account | 8 failures / 10 min | HIGH |
| `MULTI_ACCOUNT_IP` | One IP targeting many accounts | 5 accounts / 10 min | HIGH |
| `PASSWORD_SPRAY` | One attempt per account across many accounts | 5 accounts, ≤3 per account / 15 min | HIGH |
| `SUCCESS_AFTER_FAILURES` | Successful login after repeated failures | 5 failures / 15 min | CRITICAL |
| `NEW_IP` | First login from a new address after history exists | 3 prior logins / 24 h | LOW |
| `UNUSUAL_TIME` | Successful login during configured off-hours | 1 event / 60 min | MEDIUM |
| `RAPID_ATTEMPTS` | Burst of any authentication attempts | 6 attempts / 1 min | MEDIUM |
| `UNUSUAL_FREQUENCY` | Abnormally frequent successful logins | 20 successes / 60 min | MEDIUM |
| `IMPOSSIBLE_TRAVEL` | Different countries within the window | 1 / 60 min | HIGH |
| `WATCHLIST_IP` | Any event from a watchlisted IP | 1 / 60 min | HIGH |
| `BLOCKLIST_IP` | Any event from a blocklisted IP | 1 / 60 min | CRITICAL |

Alert deduplication uses `rule.key + subject` and the rule's cooldown (30 minutes by default).
Repeated scans refresh the existing active alert instead of creating duplicates.

---

## Log collection

### A. Real Django logins (automatic)

Every login success, failure and logout handled by the application is recorded automatically.
No configuration is needed beyond running the app.

### B. Local Linux auth log (same host as Django)

1. Sign in as Administrator and open **Log Sources → Add source**.
2. Choose `/var/log/auth.log` (or a sample type), enter the absolute path and save.
3. Run the collector once, or schedule it:

```bash
python manage.py collect_logs
```

Example cron entry (every minute):

```cron
* * * * * cd /opt/sentinel-soc && /opt/sentinel-soc/.venv/bin/python manage.py collect_logs >> /var/log/sentinel-collector.log 2>&1
```

The reader stores the last byte offset, reads only complete new lines, detects truncation or
rotation (size smaller than the stored offset) and restarts from the beginning. Missing files
and permission errors set a visible source health state instead of crashing the job.

### C. Remote Linux collector over HTTP

Use this when the Django app runs on a different machine from the monitored Linux host.
The helper is pure standard-library Python and keeps its own cursor file.

1. Set a shared token on the server in `.env`:

```env
SECURITY_INGEST_TOKEN=replace-with-a-long-random-token
```

2. Copy `scripts/linux_collector.py` to the monitored host and run:

```bash
export SECURITY_INGEST_TOKEN="replace-with-a-long-random-token"
python3 scripts/linux_collector.py \
  --file /var/log/auth.log \
  --url http://soc.internal:8000/api/ingest/auth-events/ \
  --source-name linux-web01 \
  --hostname web01
```

3. Keep it running continuously:

```bash
python3 scripts/linux_collector.py --file /var/log/auth.log \
  --url http://soc.internal:8000/api/ingest/auth-events/ --interval 60
```

Or run it once per minute from cron. For systemd journal instead of a file:

```bash
python3 scripts/linux_collector.py --journal --unit ssh \
  --url http://soc.internal:8000/api/ingest/auth-events/
```

Collector properties:

- Sends only new complete lines and advances its state file after a successful POST.
- Handles log rotation by resetting its offset when the file shrinks.
- Uses the `X-Ingest-Token` shared secret and rate limits requests server-side.
- Rejects batches larger than `INGEST_MAX_LINES`.
- The server records an audit entry for each accepted batch.

### D. Sample logs and demo data

Generate a realistic sample file:

```bash
python scripts/generate_sample_logs.py
```

Then either use **Log Sources → Import sample log** in the UI, or run:

```bash
python manage.py import_auth_log samples/sample_auth.log
```

Use `--real` to mark imported events as genuinely collected rather than simulated, and
`--no-detection` to skip the post-import scan.

---

## Management commands

| Command | Purpose |
| --- | --- |
| `python manage.py migrate` | Apply database schema and seed settings/rules/sources |
| `python manage.py seed_demo` | Create demo users and simulated events/alerts/incidents (idempotent) |
| `python manage.py seed_demo --reset` | Remove and rebuild the simulated demo dataset |
| `python manage.py seed_demo --reset-passwords` | Reset documented demo passwords on existing accounts |
| `python manage.py seed_demo --no-detection` | Create events without running detection |
| `python manage.py run_detection` | Evaluate all enabled rules once (cron friendly) |
| `python manage.py run_detection --as-of 2026-01-01T02:30:00+05:30` | Evaluate rules as of a specific time |
| `python manage.py collect_logs` | Incrementally read all configured local log sources |
| `python manage.py import_auth_log <path>` | Import an auth log / journal export file |
| `python manage.py enrich_ips` | Enrich observed public IPs via the free GeoIP service |
| `python manage.py enrich_ips --include-private` | Also cache local records for private/reserved addresses |
| `python manage.py createsuperuser` | Create an additional administrator |

Schedule detection and enrichment in production, for example:

```cron
*/2 * * * * cd /opt/sentinel-soc && .venv/bin/python manage.py run_detection
15 3 * * *   cd /opt/sentinel-soc && .venv/bin/python manage.py enrich_ips --limit 100
```

---

## Configuration reference

Configuration is read from environment variables and `.env`. Important variables:

| Variable | Default | Notes |
| --- | --- | --- |
| `DJANGO_SECRET_KEY` | development key | **Replace in production** |
| `DJANGO_DEBUG` | `True` | Set `False` in production |
| `DJANGO_ALLOWED_HOSTS` | `127.0.0.1,localhost` | Comma-separated hostnames |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | empty | Required for cross-origin HTTPS deployments |
| `SITE_NAME` | `Sentinel SOC` | Branding in the UI |
| `DB_ENGINE` | `sqlite3` | `sqlite3` or `mysql` |
| `DB_NAME` / `DB_USER` / `DB_PASSWORD` / `DB_HOST` / `DB_PORT` | SQLite file / MySQL defaults | Database connection |
| `TIME_ZONE` | `Asia/Kolkata` | Used for off-hours logic and display |
| `SESSION_COOKIE_AGE` | `28800` | Session cookie lifetime (seconds) |
| `LOGIN_MAX_ATTEMPTS` | `12` | Login throttling limit per IP |
| `LOGIN_RATE_WINDOW_MINUTES` | `5` | Login throttling window |
| `SECURITY_INGEST_TOKEN` | empty | Shared secret for the remote collector; empty disables the API |
| `INGEST_MAX_LINES` | `2000` | Maximum lines per collector batch |
| `GEOIP_LOOKUP_ENABLED` | `True` | Default for the GeoIP setting |
| `AUTO_DETECTION_ENABLED` | `True` | Default for automatic post-login scans |
| `SECURE_SSL_REDIRECT` / `SESSION_COOKIE_SECURE` / `CSRF_COOKIE_SECURE` / `SECURE_HSTS_SECONDS` | secure defaults when `DEBUG=False` | Enable according to your TLS setup |
| `EMAIL_BACKEND` / `EMAIL_HOST` / ... | console backend | Configure SMTP for real email alerts |

Runtime security settings (cooldown, off-hours, risk weights, rate limits, GeoIP, email and
ingestion toggles) are stored in the database and editable at **/settings/** by administrators.

---

## Reports and exports

Nine reports are available under **/reports/**:

- Daily, weekly and monthly login reports
- Failed login report
- Suspicious activity report
- Brute-force detection report
- IP activity report
- Incident summary
- Alert summary

Each report supports a start/end date range and can be downloaded as **CSV** or **PDF**. A
separate CSV export is available from the Login Activity page. Exports are recorded in the
audit log. The PDF writer produces a valid PDF 1.4 document using only the Python standard
library, so it works fully offline.

---

## Testing

```bash
python manage.py test apps
```

The suite contains **52 tests** covering:

- Authentication, login event capture, administrator audit logging, logout method and role helpers
- RBAC for settings, user management and alert actions
- Detection rules, deduplication, disabled rules, monitoring kill-switch and risk scoring
- Auth-log parsing (ISO and syslog formats), duplicate suppression, incremental reading,
  rotation handling and missing-file health
- Collector API token enforcement, malformed payloads and duplicate batches
- IP intelligence privacy behaviour, watch/block actions and HTTP blocking middleware
- Report generation, CSV/PDF exports and empty/invalid report handling
- Rendering of every primary sidebar page and core administrator POST actions

Example expected result:

```text
Ran 52 tests in 48s
OK
```

---

## Security notes

- Passwords are hashed by Django; the application never stores or logs credentials.
- All state-changing views are CSRF-protected and require POST.
- Login is rate limited per source IP; repeated failures are also visible as security events.
- Sessions time out after the configured idle period (minimum 5 minutes).
- Login is required by default; only login, password reset, health and the token-protected
  ingestion endpoint are public.
- Role checks are enforced server-side on every view, not just hidden in the UI.
- IP blocking is **application-level only**: blocked clients receive HTTP 403 from Django. No
  iptables, nftables, Windows Firewall or cloud security-group rules are changed.
- GeoIP lookup is skipped for private, loopback and reserved addresses. Public addresses may
  be sent to the free `ip-api.com` service unless GeoIP is disabled in Settings.
- Administrative actions, report exports and collector batches are written to the audit log.
- Secrets are read from environment variables / `.env`; `.env` is excluded by `.gitignore`.
- Demo data is flagged with `is_simulated=True` and simulated IP intelligence uses documentation
  ranges (TEST-NET / RFC 5737) with an explicit "simulated" label.

### Recovering from a self-inflicted IP block

If you block the address you are browsing from, the UI will return 403. Remove the entry from
the server shell:

```bash
python manage.py shell -c "from apps.ip_intelligence.models import IPBlocklist; IPBlocklist.objects.filter(ip='YOUR.IP.HERE').update(is_active=False)"
```

Then clear the application cache by restarting the development server.

---

## Production checklist

1. Set `DJANGO_DEBUG=False` and a long random `DJANGO_SECRET_KEY`.
2. Set `DJANGO_ALLOWED_HOSTS` and `DJANGO_CSRF_TRUSTED_ORIGINS` to your real hostnames.
3. Serve over HTTPS and set `SECURE_SSL_REDIRECT=True`, `SESSION_COOKIE_SECURE=True`,
   `CSRF_COOKIE_SECURE=True`; enable HSTS only after verifying HTTPS.
4. Replace or remove all demo accounts and their documented passwords.
5. Configure a strong `SECURITY_INGEST_TOKEN` and restrict collector API access by network.
6. Run `python manage.py collectstatic --noinput` and serve `staticfiles/` with your web server.
7. Use MySQL by setting `DB_ENGINE=mysql` and the related variables if SQLite is not suitable.
8. Run a WSGI server (for example Gunicorn on Linux) behind Nginx; the development server is
   not intended for production.
9. Schedule `collect_logs` / `run_detection` / `enrich_ips` from cron or systemd timers.
10. Configure SMTP if you want email notifications; otherwise in-app notifications still work.
11. Back up the database and protect access to `logs/application.log`.

---

## Limitations

- This is a teaching/demonstration SOC platform, not a replacement for a SIEM or EDR.
- Detection is rule-based and operates on stored authentication events; there is no machine
  learning, packet capture or endpoint telemetry.
- GeoIP data comes from a free service and is approximate; lookups fail gracefully offline.
- IP blocking affects only this Django application. Upstream firewalls and load balancers must
  be managed separately.
- There is no multi-tenancy, SSO, MFA or external identity provider integration.
- The PDF writer is intentionally minimal (plain tables and text, no charts or embedded fonts).
- Email notifications are best-effort and sent synchronously.
- The bundled SQLite database and demo credentials are for local use only.
- In-app notifications are broadcast to Admin/Analyst roles; there is no per-user preference UI.

---

## Troubleshooting

| Symptom | Resolution |
| --- | --- |
| `Invalid HTTP_HOST header` | Add the hostname to `DJANGO_ALLOWED_HOSTS` and restart. |
| `No module named django` | Activate the virtual environment and run `pip install -r requirements.txt`. |
| Login page shows too many attempts | Wait for the rate-limit window to expire (default 5 minutes) or adjust the login limit in Settings. |
| Collector API returns 503 | Set `SECURITY_INGEST_TOKEN` in `.env` and restart the server. |
| Collector API returns 401 | The `X-Ingest-Token` header does not match the server token. |
| GeoIP fields stay empty | The free service may be unreachable or the address is private/reserved; enable GeoIP in Settings and check outbound connectivity. |
| No alerts after importing logs | Historical events may fall outside rule windows. Run `python manage.py run_detection`, verify rules are enabled, and check **Log Sources** health. |
| Log source shows permission denied | Grant the Django service account read access (dedicated group or a readable copy of the log). |
| Times look wrong | Set `TIME_ZONE` correctly; off-hours rules use the configured local time zone. |
| Charts do not render | Confirm `static/vendor/chart.umd.min.js` exists and static files are served. |

---

*Sentinel SOC is an educational cybersecurity project. Use it responsibly and only monitor
systems you are authorised to monitor.*
