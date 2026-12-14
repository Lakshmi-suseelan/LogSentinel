from django import forms

from .models import SecuritySettings


class SecuritySettingsForm(forms.ModelForm):
    class Meta:
        model = SecuritySettings
        exclude = ("updated_by", "updated_at")
        widgets = {
            "notification_recipients": forms.Textarea(attrs={"rows": 2}),
        }

    def clean(self):
        cleaned = super().clean()
        start = cleaned.get("off_hours_start")
        end = cleaned.get("off_hours_end")
        if start is not None and end is not None and start == end:
            raise forms.ValidationError(
                "Off-hours start and end cannot be identical; disable the rule instead."
            )
        recipients = cleaned.get("notification_recipients", "")
        if cleaned.get("email_notifications_enabled") and not recipients.strip():
            self.add_error(
                "notification_recipients",
                "Add at least one recipient before enabling email notifications.",
            )
        if recipients:
            for email in recipients.split(","):
                email = email.strip()
                if email and "@" not in email:
                    self.add_error(
                        "notification_recipients", f"'{email}' is not a valid email address."
                    )
                    break
        return cleaned
