"""Validates the submitted manifest and parses it into dependencies."""
from django import forms
from django.conf import settings

from .parsers import ManifestError, detect_source_type, parse_manifest


class ManifestForm(forms.Form):
    manifest_text = forms.CharField(
        required=False, max_length=200_000, label="Paste your manifest",
        widget=forms.Textarea(attrs={
            "rows": 12, "spellcheck": "false", "id": "manifest-text",
            "placeholder": '{\n  "dependencies": {\n    "express": "^4.18.2"\n  }\n}\n\n...or paste a requirements.txt',
        }))
    manifest_file = forms.FileField(required=False, label="Upload a file",
                                    widget=forms.ClearableFileInput(attrs={"accept": ".json,.txt", "id": "manifest-file"}))
    include_dev = forms.BooleanField(required=False, initial=True, label="Include devDependencies")
    check_github = forms.BooleanField(required=False, label="Also check GitHub for archived repositories")

    def clean_manifest_file(self):
        f = self.cleaned_data.get("manifest_file")
        if f and f.size > settings.MAX_UPLOAD_BYTES:
            raise forms.ValidationError("That file is too large (limit 500 KB).")
        return f

    def clean(self):
        cleaned = super().clean()
        if self.errors:
            return cleaned

        upload = cleaned.get("manifest_file")
        filename = ""
        if upload:
            try:
                text = upload.read().decode("utf-8-sig")
            except UnicodeDecodeError:
                raise forms.ValidationError("That file isn't plain text. Upload a package.json or requirements.txt.")
            filename = upload.name
        else:
            text = cleaned.get("manifest_text", "")

        if not text.strip():
            raise forms.ValidationError("Paste a package.json / requirements.txt, or upload one.")

        source_type = detect_source_type(text, filename)
        try:
            deps = parse_manifest(text, source_type, include_dev=cleaned.get("include_dev", False))
        except ManifestError as exc:
            raise forms.ValidationError(str(exc))

        if not deps:
            raise forms.ValidationError(
                f"No registry dependencies found in that {source_type}. "
                f"(Git, URL, file and workspace dependencies are skipped.)")
        if len(deps) > settings.MAX_DEPENDENCIES:
            raise forms.ValidationError(
                f"Found {len(deps)} dependencies; this app checks up to {settings.MAX_DEPENDENCIES} at a time.")

        cleaned.update(dependencies=deps, source_type=source_type, source_name=filename or source_type)
        return cleaned
