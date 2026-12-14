from django.conf import settings
from django.db import models

from apps.monitoring.models import RiskLevel


class RuleCategory(models.TextChoices):
    BRUTE_FORCE = "BRUTE_FORCE", "Brute force"
    PASSWORD_SPRAY = "PASSWORD_SPRAY", "Password spraying"
    SUSPICIOUS = "SUSPICIOUS", "Suspicious login"
    CORRELATION = "CORRELATION", "Correlation"
    IP_REPUTATION = "IP_REPUTATION", "IP reputation"


class DetectionRule(models.Model):
    """Administrator-tunable rule used by the detection engine."""

    key = models.CharField(max_length=48, unique=True)
    name = models.CharField(max_length=120)
    category = models.CharField(max_length=24, choices=RuleCategory.choices)
    description = models.TextField(blank=True)
    enabled = models.BooleanField(default=True)
    threshold = models.PositiveIntegerField(default=10)
    secondary_threshold = models.PositiveIntegerField(
        null=True,
        blank=True,
        help_text="Optional second limit (e.g. max attempts per username for spraying).",
    )
    window_minutes = models.PositiveIntegerField(default=5)
    severity = models.CharField(
        max_length=10, choices=RiskLevel.choices, default=RiskLevel.HIGH
    )
    risk_score = models.PositiveSmallIntegerField(default=70)
    cooldown_minutes = models.PositiveIntegerField(
        null=True, blank=True, help_text="Blank uses the global alert cooldown."
    )
    recommended_steps = models.TextField(blank=True)
    sort_order = models.PositiveIntegerField(default=0)
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="rule_updates",
    )

    class Meta:
        ordering = ["sort_order", "name"]

    def __str__(self) -> str:
        return self.name

    @property
    def severity_badge(self) -> str:
        from apps.monitoring.models import RISK_BADGES

        return RISK_BADGES.get(self.severity, "badge-neutral")

    @property
    def effective_cooldown(self) -> int:
        from apps.settings_manager.services import get_security_settings

        return self.cooldown_minutes or get_security_settings().alert_cooldown_minutes


DEFAULT_RULES = [
    {
        "key": "BRUTE_FORCE_IP",
        "name": "Brute force from a single IP",
        "category": RuleCategory.BRUTE_FORCE,
        "description": (
            "Repeated failed authentications from one IP address inside the time window. "
            "Severity escalates to critical at twice the threshold."
        ),
        "threshold": 10,
        "window_minutes": 5,
        "severity": RiskLevel.HIGH,
        "risk_score": 75,
        "cooldown_minutes": 30,
        "sort_order": 10,
        "recommended_steps": (
            "Review the source IP and targeted accounts. Confirm whether the activity is "
            "authorized. Consider adding the IP to the blocklist and resetting exposed "
            "credentials. Check for any successful login from the same IP."
        ),
    },
    {
        "key": "BRUTE_FORCE_USER",
        "name": "Repeated failures against one account",
        "category": RuleCategory.BRUTE_FORCE,
        "description": (
            "A single username receives repeated authentication failures, which may indicate "
            "credential guessing or a targeted account attack."
        ),
        "threshold": 8,
        "window_minutes": 10,
        "severity": RiskLevel.HIGH,
        "risk_score": 70,
        "cooldown_minutes": 30,
        "sort_order": 20,
        "recommended_steps": (
            "Contact the account owner, verify recent activity, force a password reset if "
            "compromise is suspected, and review sessions for the account."
        ),
    },
    {
        "key": "MULTI_ACCOUNT_IP",
        "name": "Multiple accounts targeted from one IP",
        "category": RuleCategory.PASSWORD_SPRAY,
        "description": (
            "One source IP attempts authentication against many distinct usernames in a short "
            "period — a common password spraying indicator."
        ),
        "threshold": 5,
        "window_minutes": 10,
        "severity": RiskLevel.HIGH,
        "risk_score": 80,
        "cooldown_minutes": 30,
        "sort_order": 30,
        "recommended_steps": (
            "Treat the source IP as hostile until proven otherwise. Review every targeted "
            "username for successful login, enforce MFA where possible, and block the IP."
        ),
    },
    {
        "key": "PASSWORD_SPRAY",
        "name": "Password spraying pattern",
        "category": RuleCategory.PASSWORD_SPRAY,
        "description": (
            "Many usernames are tried from one IP with very few attempts per username, "
            "consistent with low-and-slow password spraying."
        ),
        "threshold": 5,
        "secondary_threshold": 3,
        "window_minutes": 15,
        "severity": RiskLevel.HIGH,
        "risk_score": 80,
        "cooldown_minutes": 45,
        "sort_order": 40,
        "recommended_steps": (
            "Correlate with successful logins from the IP, review account lockout policies, "
            "and require password resets for targeted accounts if any authentication succeeded."
        ),
    },
    {
        "key": "SUCCESS_AFTER_FAILURES",
        "name": "Successful login after repeated failures",
        "category": RuleCategory.CORRELATION,
        "description": (
            "A successful authentication follows a burst of failures from the same IP — "
            "possible account takeover after credential guessing."
        ),
        "threshold": 5,
        "window_minutes": 15,
        "severity": RiskLevel.CRITICAL,
        "risk_score": 92,
        "cooldown_minutes": 60,
        "sort_order": 50,
        "recommended_steps": (
            "Immediately verify the login with the account owner. Review session activity, "
            "force a password reset, revoke sessions, and consider isolating the account."
        ),
    },
    {
        "key": "NEW_IP",
        "name": "Login from a new IP for an established user",
        "category": RuleCategory.SUSPICIOUS,
        "description": (
            "An existing user authenticates from an IP not previously seen for that account. "
            "This is informational context, not proof of compromise."
        ),
        "threshold": 3,
        "window_minutes": 1440,
        "severity": RiskLevel.LOW,
        "risk_score": 25,
        "cooldown_minutes": 720,
        "sort_order": 60,
        "recommended_steps": (
            "Confirm the login with the user, compare with travel or expected remote access, "
            "and correlate with other alerts before escalating."
        ),
    },
    {
        "key": "UNUSUAL_TIME",
        "name": "Login during unusual hours",
        "category": RuleCategory.SUSPICIOUS,
        "description": (
            "Successful authentication occurred during the configured off-hours window."
        ),
        "threshold": 1,
        "window_minutes": 60,
        "severity": RiskLevel.LOW,
        "risk_score": 20,
        "cooldown_minutes": 1440,
        "sort_order": 70,
        "recommended_steps": (
            "Validate that the user was expected to be active. Correlate with new-IP and "
            "failure-based alerts."
        ),
    },
    {
        "key": "RAPID_ATTEMPTS",
        "name": "Rapid authentication attempts",
        "category": RuleCategory.SUSPICIOUS,
        "description": (
            "A high number of authentication attempts from one IP in a very short window."
        ),
        "threshold": 6,
        "window_minutes": 1,
        "severity": RiskLevel.MEDIUM,
        "risk_score": 55,
        "cooldown_minutes": 15,
        "sort_order": 80,
        "recommended_steps": (
            "Inspect the request rate, user agents and targeted accounts. Rate limiting and "
            "temporary blocking are appropriate if the source is not expected."
        ),
    },
    {
        "key": "UNUSUAL_FREQUENCY",
        "name": "Unusual login frequency",
        "category": RuleCategory.SUSPICIOUS,
        "description": (
            "An account authenticates far more often than expected within the time window."
        ),
        "threshold": 20,
        "window_minutes": 60,
        "severity": RiskLevel.MEDIUM,
        "risk_score": 50,
        "cooldown_minutes": 120,
        "sort_order": 90,
        "recommended_steps": (
            "Check whether the volume is legitimate automation. Review source IPs and "
            "consider API/credential compromise if abnormal."
        ),
    },
    {
        "key": "IMPOSSIBLE_TRAVEL",
        "name": "Impossible travel indicator",
        "category": RuleCategory.CORRELATION,
        "description": (
            "Successful logins for one account come from different countries within a period "
            "too short for physical travel. Requires geolocation data for public IPs."
        ),
        "threshold": 1,
        "window_minutes": 60,
        "severity": RiskLevel.HIGH,
        "risk_score": 80,
        "cooldown_minutes": 60,
        "sort_order": 100,
        "recommended_steps": (
            "Confirm whether a VPN or proxy is in use. Verify with the user and revoke "
            "sessions if the activity cannot be explained."
        ),
    },
    {
        "key": "WATCHLIST_IP",
        "name": "Activity from watchlisted IP",
        "category": RuleCategory.IP_REPUTATION,
        "description": "Authentication activity originated from an IP on the watchlist.",
        "threshold": 1,
        "window_minutes": 60,
        "severity": RiskLevel.HIGH,
        "risk_score": 70,
        "cooldown_minutes": 60,
        "sort_order": 110,
        "recommended_steps": (
            "Review all events from this IP and the accounts it touched. Decide whether it "
            "should become a confirmed blocklist entry."
        ),
    },
    {
        "key": "BLOCKLIST_IP",
        "name": "Activity from blocklisted IP",
        "category": RuleCategory.IP_REPUTATION,
        "description": "Authentication activity originated from an administratively blocked IP.",
        "threshold": 1,
        "window_minutes": 60,
        "severity": RiskLevel.CRITICAL,
        "risk_score": 95,
        "cooldown_minutes": 30,
        "sort_order": 120,
        "recommended_steps": (
            "Treat as hostile. Confirm application-level blocking is active for the IP, audit "
            "all related sessions and notify the account owners involved."
        ),
    },
]
