from pathlib import Path

from django import forms

from .models import LogSource


class LogSourceForm(forms.ModelForm):
    class Meta:
        model = LogSource
        fields = ("name", "source_type", "hostname", "path", "is_active")
        widgets = {"is_active": forms.CheckboxInput()}
        help_texts = {
            "path": (
                "Path readable by the Django process, e.g. /var/log/auth.log on Linux or a "
                "local sample file on Windows."
            )
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for name, field in self.fields.items():
            if name == "is_active":
                field.widget.attrs.setdefault("class", "form-check-input")
            elif isinstance(field.widget, forms.Select):
                field.widget.attrs.setdefault("class", "form-select")
            else:
                field.widget.attrs.setdefault("class", "form-control")

    def clean(self):
        cleaned = super().clean()
        source_type = cleaned.get("source_type")
        path = (cleaned.get("path") or "").strip()
        if source_type in {"LINUX_AUTH", "SAMPLE"} and not path:
            self.add_error("path", "A local file path is required for this source type.")
        return cleaned


class SampleUploadForm(forms.Form):
    source_name = forms.CharField(
        max_length=120, label="Source name", required=False,
        help_text="Defaults to the uploaded filename.",
    )
    log_file = forms.FileField(
        help_text="auth.log / journalctl text export (.log or .txt, max 5 MB)."
    )
    simulated = forms.BooleanField(
        initial=True,
        required=False,
        label="Mark imported events as simulated",
        help_text="Keep this checked for demo data so it is clearly labelled.",
    )

    def clean_log_file(self):
        upload = self.cleaned_data["log_file"]
        if upload.size > 5 * 1024 * 1024:
            raise forms.ValidationError("File exceeds the 5 MB upload limit.")
        suffix = Path(upload.name).suffix.lower()
        if suffix not in {".log", ".txt", ".out", ""}:
            raise forms.ValidationError("Upload a .log or .txt file.")
        return upload
