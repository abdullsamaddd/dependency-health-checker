"""Run with: python manage.py test

The registries are mocked, so these tests need no network access and no PostgreSQL.
"""
from datetime import datetime, timedelta, timezone
from unittest import mock

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import SimpleTestCase, TestCase
from django.urls import reverse

from . import registry_service as registry
from .data import Dependency, PackageInfo, RepoInfo, Vulnerability
from .health_score import build_suggestions, project_score, score_band, score_dependency
from .models import Analysis
from .parsers import ManifestError, detect_source_type, parse_package_json, parse_requirements

NOW = datetime(2026, 12, 21, tzinfo=timezone.utc)


def info(days_ago, name="pkg", deprecated=None, latest="1.0.0"):
    return PackageInfo(name=name, latest_version=latest, deprecated=deprecated,
                       release_dates=[NOW - timedelta(days=days_ago)])


DEP = Dependency(name="pkg", ecosystem="PyPI")


class ParserTests(SimpleTestCase):
    def test_requirements(self):
        deps = {d.name: d for d in parse_requirements(
            "# c\nRequests==2.31.0\nflask>=2.0,<3  # x\nDjango_Rest.Framework[e]~=3.14 ; python_version>'3'\n"
            "-r other.txt\ngit+https://github.com/a/b.git\npkg @ https://x/y.zip\nnumpy\nrequests==1\n")}
        self.assertEqual(set(deps), {"requests", "flask", "django-rest-framework", "numpy"})
        self.assertEqual(deps["requests"].pinned, "2.31.0")
        self.assertIsNone(deps["flask"].pinned)

    def test_package_json(self):
        text = ('{"dependencies": {"express": "^4.18.2", "lodash": "4.17.21", "loc": "file:../x", '
                '"gh": "user/repo"}, "devDependencies": {"jest": "~29.0.0"}}')
        deps = {d.name: d for d in parse_package_json(text)}
        self.assertEqual(set(deps), {"express", "lodash", "jest"})
        self.assertEqual(deps["lodash"].pinned, "4.17.21")
        self.assertTrue(deps["jest"].dev)
        self.assertNotIn("jest", {d.name for d in parse_package_json(text, include_dev=False)})

    def test_invalid_json(self):
        with self.assertRaises(ManifestError):
            parse_package_json("{nope")

    def test_detect(self):
        self.assertEqual(detect_source_type('  {"a": 1}'), "package.json")
        self.assertEqual(detect_source_type("flask\n"), "requirements.txt")
        self.assertEqual(detect_source_type("flask", "deps.json"), "package.json")


class ScoringTests(SimpleTestCase):
    def test_fresh_is_healthy(self):
        h = score_dependency(DEP, info(30), [], None, NOW, "1.0.0")
        self.assertEqual((h.score, h.status, h.maintenance), (100, "HEALTHY", "ACTIVE"))

    def test_old_is_abandoned(self):
        h = score_dependency(DEP, info(2500), [], None, NOW, "1.0.0")
        self.assertEqual((h.score, h.status), (45, "ABANDONED"))

    def test_deprecated_and_archived(self):
        self.assertEqual(score_dependency(DEP, info(5, deprecated="use x"), [], None, NOW, "1").maintenance, "DEPRECATED")
        h = score_dependency(DEP, info(5), [], RepoInfo(url="u", archived=True), NOW, "1")
        self.assertEqual((h.maintenance, h.status), ("ARCHIVED", "ABANDONED"))

    def test_vulns_cap_and_floor(self):
        h = score_dependency(DEP, info(10), [Vulnerability("A", "", "CRITICAL"), Vulnerability("B", "", "HIGH")],
                             None, NOW, "1")
        self.assertEqual((h.score, h.status), (40, "AT RISK"))
        h = score_dependency(DEP, info(4000, deprecated="x"), [Vulnerability("A", "", "CRITICAL")] * 5, None, NOW, "1")
        self.assertEqual(h.score, 0)

    def test_project_score_penalises_abandoned(self):
        good = score_dependency(DEP, info(10), [], None, NOW, "1")
        dead = score_dependency(DEP, info(3000), [], None, NOW, "1")  # 45, abandoned
        self.assertEqual(project_score([good, dead]), round((100 + 45) / 2) - 5)
        self.assertIsNone(project_score([]))

    def test_bands(self):
        self.assertEqual([score_band(s)[0] for s in (90, 70, 50, 10, None)],
                         ["healthy", "watch", "at-risk", "unhealthy", "unknown"])

    def test_suggestions(self):
        dead = score_dependency(Dependency("old", "npm"), info(3000), [], None, NOW, "1")
        vuln = score_dependency(Dependency("bad", "npm"), info(10), [Vulnerability("G", "", "HIGH")], None, NOW, "1")
        tips = build_suggestions([dead, vuln])
        self.assertTrue(any("Replace 'old'" in t for t in tips))
        self.assertTrue(any("'bad'" in t and "vulnerabilit" in t for t in tips))


def fake_pypi(name):
    if name == "missing":
        raise registry.PackageNotFoundError(name)
    if name == "oldlib":
        return info(3000, name=name)
    return info(20, name=name, latest="2.0.0")


def fake_npm(name):
    return PackageInfo(name=name, latest_version="1.3.0", deprecated="use String.padStart",
                       release_dates=[NOW - timedelta(days=200)])


def fake_vulns(name, eco, version):
    return [Vulnerability("GHSA-1", "Bad bug", "HIGH")] if name == "flask" else []


@mock.patch("checker.registry_service.get_vulnerabilities", fake_vulns)
@mock.patch("checker.registry_service.get_npm_package", fake_npm)
@mock.patch("checker.registry_service.get_pypi_package", fake_pypi)
class ViewTests(TestCase):
    def post(self, **data):
        return self.client.post(reverse("checker:home"), data)

    def test_home_loads(self):
        self.assertContains(self.client.get(reverse("checker:home")), "Analyze dependencies")

    def test_analyze_requirements_and_view_report(self):
        resp = self.post(manifest_text="flask==2.0.0\noldlib\nmissing\n")
        a = Analysis.objects.get()
        self.assertRedirects(resp, reverse("checker:report", args=[a.pk]))
        self.assertEqual((a.dependency_count, a.abandoned_count, a.vulnerable_count), (3, 1, 1))
        self.assertEqual(a.source_type, "requirements.txt")
        report = self.client.get(reverse("checker:report", args=[a.pk]))
        self.assertContains(report, "oldlib")
        self.assertContains(report, "GHSA-1")
        self.assertContains(report, "was not found on PyPI")

    def test_analyze_uploaded_package_json(self):
        f = SimpleUploadedFile("package.json", b'{"dependencies": {"left-pad": "1.3.0"}}')
        self.client.post(reverse("checker:home"), {"manifest_file": f})
        a = Analysis.objects.get()
        self.assertEqual(a.source_type, "package.json")
        self.assertEqual(a.results.get().status, "ABANDONED")

    def test_validation_errors(self):
        self.assertContains(self.post(manifest_text="   "), "Paste a package.json")
        self.assertContains(self.post(manifest_text="{broken"), "valid JSON")
        self.assertContains(self.post(manifest_text="# only a comment"), "No registry dependencies")
        self.assertEqual(Analysis.objects.count(), 0)

    def test_too_many_dependencies(self):
        with self.settings(MAX_DEPENDENCIES=2):
            self.assertContains(self.post(manifest_text="a\nb\nc\n"), "up to 2 at a time")

    def test_history_and_export(self):
        self.post(manifest_text="oldlib\n")
        a = Analysis.objects.get()
        self.assertContains(self.client.get(reverse("checker:history")), "requirements.txt")
        data = self.client.get(reverse("checker:export", args=[a.pk])).json()
        self.assertEqual(data["dependencies"][0]["name"], "oldlib")
        self.assertEqual(self.client.get(reverse("checker:report", args=[9999])).status_code, 404)

    def test_empty_history(self):
        self.assertContains(self.client.get(reverse("checker:history")), "No analyses yet")


class RegistryDownTests(TestCase):
    @mock.patch("checker.registry_service.get_pypi_package", side_effect=registry.RegistryError("boom"))
    def test_all_errors_show_friendly_message(self, _):
        resp = self.client.post(reverse("checker:home"), {"manifest_text": "flask\n"})
        self.assertContains(resp, "Couldn&#x27;t reach PyPI")
        self.assertEqual(Analysis.objects.count(), 0)

    @mock.patch("checker.registry_service.get_vulnerabilities", side_effect=registry.RegistryError("osv down"))
    @mock.patch("checker.registry_service.get_pypi_package", lambda n: info(10, name=n))
    def test_vuln_lookup_failure_warns(self, _):
        self.client.post(reverse("checker:home"), {"manifest_text": "flask\n"})
        a = Analysis.objects.get()
        self.assertTrue(any("Vulnerability data was unavailable" in w for w in a.warnings))
