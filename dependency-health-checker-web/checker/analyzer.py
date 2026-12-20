"""Ties the registry service and the scoring rules together, and saves results."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import List, Optional

from django.db import transaction

from . import registry_service as registry
from .data import Dependency, DependencyHealth
from .health_score import (VULN_LOOKUP_FAILED, build_suggestions, build_warnings,
                           project_score, score_dependency, worst_severity)
from .models import Analysis, DependencyResult
from .parsers import PYPI


def analyze_one(dep: Dependency, use_github: bool, now: datetime) -> DependencyHealth:
    try:
        info = (registry.get_pypi_package if dep.ecosystem == PYPI else registry.get_npm_package)(dep.name)
    except registry.PackageNotFoundError:
        return DependencyHealth(dependency=dep, status="NOT FOUND", maintenance="UNKNOWN",
                                error=f"'{dep.name}' was not found on {dep.ecosystem}.")
    except registry.RegistryError as exc:
        return DependencyHealth(dependency=dep, status="ERROR", error=str(exc))

    # Check the pinned version if there is one, otherwise assume the latest will be installed.
    version = dep.pinned or info.latest_version
    extra = []
    try:
        vulns = registry.get_vulnerabilities(dep.name, dep.ecosystem, version)
    except registry.RegistryError as exc:
        vulns = []
        extra.append(f"{VULN_LOOKUP_FAILED}: {exc}")

    repo = registry.get_github_repo(info.repo_url) if use_github else None
    health = score_dependency(dep, info, vulns, repo, now, version)
    if not dep.pinned and version:
        health.reasons.append(f"Version not pinned; checked against latest ({version})")
    health.reasons.extend(extra)
    return health


def analyze_dependencies(deps: List[Dependency], use_github: bool = False,
                         workers: int = 8, now: Optional[datetime] = None) -> List[DependencyHealth]:
    now = now or datetime.now(timezone.utc)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(lambda d: analyze_one(d, use_github, now), deps))


@transaction.atomic
def save_analysis(results: List[DependencyHealth], source_type: str, source_name: str,
                  include_dev: bool, used_github: bool) -> Analysis:
    analysis = Analysis.objects.create(
        source_type=source_type, source_name=source_name, include_dev=include_dev,
        used_github=used_github, overall_score=project_score(results),
        dependency_count=len(results),
        healthy_count=sum(1 for r in results if r.status == "HEALTHY"),
        attention_count=sum(1 for r in results if r.status in ("WATCH", "AT RISK", "UNHEALTHY")),
        abandoned_count=sum(1 for r in results if r.status == "ABANDONED"),
        vulnerable_count=sum(1 for r in results if r.vulns),
        suggestions=build_suggestions(results), warnings=build_warnings(results),
    )
    DependencyResult.objects.bulk_create([
        DependencyResult(
            analysis=analysis, name=r.dependency.name, ecosystem=r.dependency.ecosystem,
            spec=r.dependency.spec, is_dev=r.dependency.dev, checked_version=r.checked_version or "",
            latest_version=r.latest_version or "", last_release=r.last_release, age_days=r.age_days,
            maintenance=r.maintenance, score=r.score, status=r.status,
            vulnerabilities=[{"id": v.id, "severity": v.severity, "summary": v.summary} for v in r.vulns],
            worst_severity=worst_severity(r.vulns) or "", reasons=r.reasons, error=r.error,
        ) for r in results
    ])
    return analysis
