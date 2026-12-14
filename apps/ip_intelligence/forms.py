from django import forms
from django.utils import timezone


def _style(form):
    for field in form.fields.values():
        field.widget.attrs.setdefault("class", "form-control")
    return form


class WatchForm(forms.Form):
    ip = forms.GenericIPAddressField(required=False)
    description = forms.CharField(max_length=200, required=False)
    reason = forms.CharField(required=False, widget=forms.Textarea(attrs={"rows": 2}))
    expires_at = forms.DateTimeField(
        required=False,
        widget=forms.DateTimeInput(
            attrs={"type": "datetime-local", "class": "form-control"}
        ),
        help_text="Optional. Leave blank for indefinite monitoring.",
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _style(self)

    def clean_expires_at(self):
        value = self.cleaned_data.get("expires_at")
        if value and value <= timezone.now():
            raise forms.ValidationError("Expiry must be in the future.")
        return value


class BlockForm(forms.Form):
    ip = forms.GenericIPAddressField(required=False)
    reason = forms.CharField(widget=forms.Textarea(attrs={"rows": 2}))
    expires_at = forms.DateTimeField(
        required=False,
        widget=forms.DateTimeInput(attrs={"type": "datetime-local", "class": "form-control"}),
        help_text="Optional. Blank means the block stays active until manually removed.",
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _style(self)

    def clean_expires_at(self):
        value = self.cleaned_data.get("expires_at")
        if value and value <= timezone.now():
            raise forms.ValidationError("Expiry must be in the future.")
        return value
