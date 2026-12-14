from django import forms

from .models import DetectionRule


class DetectionRuleForm(forms.ModelForm):
    class Meta:
        model = DetectionRule
        fields = (
            "enabled",
            "threshold",
            "secondary_threshold",
            "window_minutes",
            "severity",
            "risk_score",
            "cooldown_minutes",
            "recommended_steps",
        )
        widgets = {
            "recommended_steps": forms.Textarea(attrs={"rows": 4}),
            "enabled": forms.CheckboxInput(attrs={"class": "form-check-input"}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for name, field in self.fields.items():
            if name == "enabled":
                continue
            css = "form-select" if isinstance(field.widget, forms.Select) else "form-control"
            field.widget.attrs.setdefault("class", css)

    def clean(self):
        cleaned = super().clean()
        if cleaned.get("risk_score", 0) > 100:
            self.add_error("risk_score", "Risk score must be between 0 and 100.")
        if cleaned.get("window_minutes", 0) < 1:
            self.add_error("window_minutes", "Window must be at least one minute.")
        return cleaned
