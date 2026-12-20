"""All scoring logic. Pure functions: data in, score / label / suggestions out.

No HTTP, no database. Open this file to see exactly why a package got the score it did.
"""
from __future__ import annotations

from datetime import datetime
from typing import List, Optional, Tuple

from .data import Dependency, DependencyHealth, PackageInfo, RepoInfo, Vulnerability

# --- Tunable rules -------------------------------------------------------------------------
AGE_PENALTIES = [(365, 0), (730, 10), (1095, 25), (1825, 40)]  # (max age in days, points lost)
AGE_PENALTY_MAX = 55            # older than the last bucket
DEPRECATED_PENALTY = 50         # deprecated on npm / Inactive on PyPI
ARCHIVED_PENALTY = 50           # archived GitHub repository
VULN_PENALTIES = {"CRITICAL": 40, "HIGH": 30, "MEDIUM": 15, "LOW": 5, "UNKNOWN": 15}
VULN_PENALTY_CAP = 60
LIKELY_ABANDONED_DAYS = 1460    # ~4 years without a release
PROJECT_ABANDONED_PENALTY = 5   # extra points off the project score per abandoned dependency
PROJECT_ABANDONED_CAP = 25
# --------------------------------------------------------------------------------------------

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
VULN_LOOKUP_FAILED = "Vulnerability lookup failed"


def score_band(score: Optional[int]) -> Tuple[str, str]:
    """(css class, label) for a 0-100 score."""
    if score is None:
        return "unknown", "Unknown"
    if score >= 80:
        return "healthy", "Healthy"
    if score >= 60:
        return "watch", "Watch"
    if score >= 40:
        return "at-risk", "At risk"
    return "unhealthy", "Unhealthy"


def maintenance_label(age_days: Optional[int], deprecated: bool, archived: bool) -> str:
    if deprecated:
        return "DEPRECATED"
    if archived:
        return "ARCHIVED"
    if age_days is None:
        return "UNKNOWN"
    if age_days <= 365:
        return "ACTIVE"
    if age_days <= 730:
        return "SLOWING"
    if age_days <= LIKELY_ABANDONED_DAYS:
        return "STALE"
    return "LIKELY ABANDONED"


def human_age(days: int) -> str:
    if days < 60:
        return f"{days} days"
    if days < 730:
        return f"{days // 30} months"
    return f"{days / 365:.1f} years"


def worst_severity(vulns: List[Vulnerability]) -> Optional[str]:
    for sev in SEVERITY_ORDER:
        if any(v.severity == sev for v in vulns):
            return sev
    return None


def score_dependency(dep: Dependency, info: PackageInfo, vulns: List[Vulnerability],
                     repo: Optional[RepoInfo], now: datetime,
                     checked_version: Optional[str]) -> DependencyHealth:
    last = max(info.release_dates) if info.release_dates else None
    age = max((now - last).days, 0) if last else None
    deprecated = bool(info.deprecated)
    archived = bool(repo and repo.archived)

    h = DependencyHealth(dependency=dep, checked_version=checked_version,
                         latest_version=info.latest_version, last_release=last,
                         age_days=age, vulns=vulns)
    h.maintenance = maintenance_label(age, deprecated, archived)

    score = 100
    if deprecated:
        score -= DEPRECATED_PENALTY
        h.reasons.append(f"Deprecated: {info.deprecated}")
    if archived:
        score -= ARCHIVED_PENALTY
        h.reasons.append("Source repository is archived (read-only)")
    if age is None:
        h.reasons.append("No release date information available")
    else:
        penalty = next((p for limit, p in AGE_PENALTIES if age <= limit), AGE_PENALTY_MAX)
        score -= penalty
        if penalty:
            h.reasons.append(f"Last release was {human_age(age)} ago")

    if vulns:
        score -= min(sum(VULN_PENALTIES.get(v.severity, 15) for v in vulns), VULN_PENALTY_CAP)
        counts = ", ".join(f"{sum(1 for v in vulns if v.severity == s)} {s.lower()}"
                           for s in SEVERITY_ORDER if any(v.severity == s for v in vulns))
        h.reasons.append(f"{len(vulns)} known vulnerabilit{'y' if len(vulns) == 1 else 'ies'} "
                         f"in {checked_version or 'this package'} ({counts})")

    if dep.pinned and info.latest_version and dep.pinned != info.latest_version:
        h.reasons.append(f"Pinned to {dep.pinned}; latest is {info.latest_version}")

    h.score = max(0, min(100, score))
    if deprecated or archived or h.maintenance == "LIKELY ABANDONED":
        h.status = "ABANDONED"
    else:
        h.status = {"healthy": "HEALTHY", "watch": "WATCH", "at-risk": "AT RISK",
                    "unhealthy": "UNHEALTHY"}[score_band(h.score)[0]]
    return h


def project_score(results: List[DependencyHealth]) -> Optional[int]:
    """Average dependency score, minus a small penalty for every abandoned dependency."""
    scored = [r.score for r in results if r.score is not None]
    if not scored:
        return None
    abandoned = sum(1 for r in results if r.status == "ABANDONED")
    penalty = min(PROJECT_ABANDONED_CAP, PROJECT_ABANDONED_PENALTY * abandoned)
    return max(0, round(sum(scored) / len(scored)) - penalty)


def build_suggestions(results: List[DependencyHealth]) -> List[str]:
    """Plain-language advice generated from every check that didn't fully pass."""
    urgent, soon, general = [], [], []
    for r in sorted(results, key=lambda r: (r.score is None, r.score or 0)):
        n = r.dependency.name
        if r.status == "NOT FOUND":
            general.append(f"'{n}' was not found on {r.dependency.ecosystem}. Check the spelling, "
                           f"or whether it's a private package.")
            continue
        if r.status == "ABANDONED":
            reason = r.reasons[0] if r.reasons else "it looks unmaintained"
            urgent.append(f"Replace '{n}': {reason[0].lower() + reason[1:]}. "
                          f"Look for a maintained alternative before building more on it.")
        if r.vulns:
            sev = worst_severity(r.vulns)
            target = f" (latest is {r.latest_version})" if r.latest_version else ""
            line = (f"Review the {len(r.vulns)} known vulnerabilit{'y' if len(r.vulns) == 1 else 'ies'} "
                    f"in '{n}' (worst: {sev.lower()}) and upgrade if a fixed version exists{target}.")
            (urgent if sev in ("CRITICAL", "HIGH") else soon).append(line)
        if r.status in ("AT RISK", "UNHEALTHY") and not r.vulns:
            soon.append(f"Keep an eye on '{n}': it scored {r.score}/100. Check its repository for recent activity.")
        elif r.status == "WATCH" and not r.vulns:
            general.append(f"'{n}' is slowing down ({r.reasons[0].lower() if r.reasons else 'no recent releases'}). "
                           f"Not urgent, but worth monitoring.")

    unpinned = [r for r in results if not r.dependency.pinned and r.status not in ("NOT FOUND", "ERROR")]
    if len(unpinned) >= 3:
        general.append(f"{len(unpinned)} dependencies aren't pinned to an exact version, so vulnerabilities "
                       f"were checked against their latest release. Commit a lock file for reproducible results.")
    return (urgent + soon + general)[:15]


def build_warnings(results: List[DependencyHealth]) -> List[str]:
    failed = sum(1 for r in results if any(x.startswith(VULN_LOOKUP_FAILED) for x in r.reasons))
    errors = sum(1 for r in results if r.status == "ERROR")
    warnings = []
    if failed:
        warnings.append(f"Vulnerability data was unavailable for {failed} package(s); "
                        f"their scores ignore vulnerabilities.")
    if errors:
        warnings.append(f"{errors} package(s) could not be checked because the registry didn't respond. "
                        f"Try again in a moment.")
    return warnings
