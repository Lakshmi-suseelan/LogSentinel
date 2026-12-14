from django.apps import AppConfig
from django.db.models.signals import post_migrate


class SettingsManagerConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.settings_manager"
    label = "settings_manager"
    verbose_name = "System Settings"

    def ready(self):
        post_migrate.connect(seed_after_migrate, sender=self, dispatch_uid="seed_defaults")


def seed_after_migrate(sender, **kwargs):
    """Create baseline settings, detection rules and log sources after migrate."""
    try:
        from apps.settings_manager.services import ensure_settings

        ensure_settings()

        from apps.detection.services import ensure_default_rules

        ensure_default_rules()

        from apps.log_collector.services import ensure_default_sources

        ensure_default_sources()
    except Exception:  # pragma: no cover - migrations must not fail
        import logging

        logging.getLogger(__name__).exception("Could not seed default configuration")
