from django import forms


class OTPForm(forms.Form):
    code = forms.RegexField(regex=r"^[0-9]{6}$")
    trust_device = forms.BooleanField(required=False)
