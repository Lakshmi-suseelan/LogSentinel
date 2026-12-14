from django import forms

from apps.accounts.models import Role, User
from apps.monitoring.models import RiskLevel

from .models import Incident, IncidentStatus


class IncidentForm(forms.ModelForm):
    class Meta:
        model = Incident
        fields = (
            "title",
            "description",
            "severity",
            "assigned_to",
            "source_ip",
            "username",
            "resolution_summary",
        )
        widgets = {
            "description": forms.Textarea(attrs={"rows": 4}),
            "resolution_summary": forms.Textarea(attrs={"rows": 3}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["assigned_to"].queryset = User.objects.filter(
            is_active=True, role__in=[Role.ADMIN, Role.ANALYST]
        )
        self.fields["assigned_to"].empty_label = "Unassigned"
        for field in self.fields.values():
            css = "form-select" if isinstance(field.widget, forms.Select) else "form-control"
            field.widget.attrs.setdefault("class", css)


class IncidentStatusForm(forms.Form):
    status = forms.ChoiceField(choices=IncidentStatus.choices)
    note = forms.CharField(required=False, widget=forms.Textarea(attrs={"rows": 3}))

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["status"].widget.attrs.setdefault("class", "form-select")
        self.fields["note"].widget.attrs.setdefault("class", "form-control")


class AssignForm(forms.Form):
    assigned_to = forms.ModelChoiceField(
        queryset=User.objects.none(), required=False, empty_label="Unassigned"
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["assigned_to"].queryset = User.objects.filter(
            is_active=True, role__in=[Role.ADMIN, Role.ANALYST]
        )
        self.fields["assigned_to"].widget.attrs.setdefault("class", "form-select")
