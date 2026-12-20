from django.db import models
from django.db.models import F

from .health_score import score_band


class Analysis(models.Model):
    """One run of the checker against one manifest."""

    SOURCE_CHOICES = [("package.json", "package.json"), ("requirements.txt", "requirements.txt")]

    source_type = models.CharField(max_length=20, choices=SOURCE_CHOICES)
    source_name = models.CharField(max_length=255, blank=True)
    include_dev = models.BooleanField(default=True)
    used_github = models.BooleanField(default=False)
    overall_score = models.PositiveSmallIntegerField(null=True, blank=True)
    dependency_count = models.PositiveIntegerField(default=0)
    healthy_count = models.PositiveIntegerField(default=0)
    attention_count = models.PositiveIntegerField(default=0)
    abandoned_count = models.PositiveIntegerField(default=0)
    vulnerable_count = models.PositiveIntegerField(default=0)
    suggestions = models.JSONField(default=list, blank=True)
    warnings = models.JSONField(default=list, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        verbose_name_plural = "analyses"

    def __str__(self):
        return f"{self.source_name or self.source_type} - {self.overall_score}/100"

    @property
    def band(self):
        return score_band(self.overall_score)[0]

    @property
    def band_label(self):
        return score_band(self.overall_score)[1]

    @property
    def ordered_results(self):
        return self.results.order_by(F("score").asc(nulls_last=True), "name")


class DependencyResult(models.Model):
    """The health result for a single dependency within an Analysis."""

    analysis = models.ForeignKey(Analysis, on_delete=models.CASCADE, related_name="results")
    name = models.CharField(max_length=214)
    ecosystem = models.CharField(max_length=10)
    spec = models.CharField(max_length=255, blank=True)
    is_dev = models.BooleanField(default=False)
    checked_version = models.CharField(max_length=100, blank=True)
    latest_version = models.CharField(max_length=100, blank=True)
    last_release = models.DateTimeField(null=True, blank=True)
    age_days = models.IntegerField(null=True, blank=True)
    maintenance = models.CharField(max_length=30, default="UNKNOWN")
    score = models.PositiveSmallIntegerField(null=True, blank=True)
    status = models.CharField(max_length=20, default="UNKNOWN")
    vulnerabilities = models.JSONField(default=list, blank=True)
    worst_severity = models.CharField(max_length=10, blank=True)
    reasons = models.JSONField(default=list, blank=True)
    error = models.TextField(blank=True)

    class Meta:
        ordering = [F("score").asc(nulls_last=True), "name"]

    def __str__(self):
        return f"{self.name} ({self.status})"

    @property
    def registry_url(self):
        if self.ecosystem == "PyPI":
            return f"https://pypi.org/project/{self.name}/"
        return f"https://www.npmjs.com/package/{self.name}"

    def to_dict(self):
        return {
            "name": self.name, "ecosystem": self.ecosystem, "spec": self.spec, "dev": self.is_dev,
            "checked_version": self.checked_version, "latest_version": self.latest_version,
            "last_release": self.last_release.isoformat() if self.last_release else None,
            "maintenance": self.maintenance, "score": self.score, "status": self.status,
            "vulnerabilities": self.vulnerabilities, "reasons": self.reasons, "error": self.error,
        }
