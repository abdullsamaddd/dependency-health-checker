"""Plain data containers. No Django, no HTTP - shared by every other module."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Optional


@dataclass(frozen=True)
class Dependency:
    name: str
    ecosystem: str  # "PyPI" or "npm"
    spec: str = ""
    pinned: Optional[str] = None  # exact version if the manifest pins one
    dev: bool = False


@dataclass
class Vulnerability:
    id: str
    summary: str
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN


@dataclass
class RepoInfo:
    url: str
    archived: bool = False
    pushed_at: Optional[datetime] = None


@dataclass
class PackageInfo:
    name: str
    latest_version: Optional[str]
    release_dates: List[datetime] = field(default_factory=list)
    deprecated: Optional[str] = None
    repo_url: Optional[str] = None


@dataclass
class DependencyHealth:
    dependency: Dependency
    checked_version: Optional[str] = None
    latest_version: Optional[str] = None
    last_release: Optional[datetime] = None
    age_days: Optional[int] = None
    maintenance: str = "UNKNOWN"
    vulns: List[Vulnerability] = field(default_factory=list)
    score: Optional[int] = None
    status: str = "UNKNOWN"
    reasons: List[str] = field(default_factory=list)
    error: str = ""
