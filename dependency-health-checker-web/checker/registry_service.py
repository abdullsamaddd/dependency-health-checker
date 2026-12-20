"""Every outgoing HTTP call lives here (PyPI, npm, OSV.dev, GitHub).

It knows nothing about Django models or templates. It returns plain data objects or raises
one of two exceptions:

    PackageNotFoundError - the registry has no such package (HTTP 404)
    RegistryError        - anything else: network problem, timeout, rate limit, bad response
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlparse

import requests
from django.conf import settings

from .data import PackageInfo, RepoInfo, Vulnerability

TIMEOUT = 15
RETRY_STATUS = (429, 500, 502, 503, 504)


class RegistryError(Exception):
    pass


class PackageNotFoundError(RegistryError):
    pass


def _request_json(method: str, url: str, headers: Optional[Dict[str, str]] = None, **kwargs) -> Any:
    hdrs = {"User-Agent": "dependency-health-checker", "Accept": "application/json"}
    hdrs.update(headers or {})
    host = urlparse(url).netloc
    last = "network error"
    for attempt in range(3):
        try:
            resp = requests.request(method, url, headers=hdrs, timeout=TIMEOUT, **kwargs)
        except requests.RequestException as exc:
            last = f"{type(exc).__name__} contacting {host}"
        else:
            if resp.status_code == 404:
                raise PackageNotFoundError(url)
            if resp.status_code in RETRY_STATUS:
                last = f"HTTP {resp.status_code} from {host}"
            elif resp.status_code >= 400:
                raise RegistryError(f"HTTP {resp.status_code} from {host}")
            else:
                try:
                    return resp.json()
                except ValueError as exc:
                    raise RegistryError(f"Invalid JSON from {host}") from exc
        if attempt < 2:
            time.sleep(1.0 * (attempt + 1))
    raise RegistryError(last)


def parse_dt(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    value = value.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        m = re.match(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(.*)", value)
        if not m:
            return None
        try:
            dt = datetime.fromisoformat(m.group(1) + m.group(2))
        except ValueError:
            return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


_GH_RE = re.compile(r"github\.com[/:]([\w.-]+)/([\w.-]+?)(?:\.git)?(?:[/#?].*)?$", re.I)


def github_slug(url: Optional[str]) -> Optional[str]:
    m = _GH_RE.search(url.strip()) if url else None
    return f"{m.group(1)}/{m.group(2)}" if m else None


def get_pypi_package(name: str) -> PackageInfo:
    """GET https://pypi.org/pypi/{name}/json"""
    data = _request_json("GET", f"https://pypi.org/pypi/{quote(name)}/json")
    info = data.get("info") or {}
    dates: List[datetime] = []
    for files in (data.get("releases") or {}).values():
        times = [t for f in files if not f.get("yanked")
                 for t in [parse_dt(f.get("upload_time_iso_8601") or f.get("upload_time"))] if t]
        if times:
            dates.append(min(times))
    deprecated = None
    if any("Development Status :: 7 - Inactive" in c for c in info.get("classifiers") or []):
        deprecated = "Marked 'Inactive' on PyPI"
    repo_url = next((u for u in list((info.get("project_urls") or {}).values()) + [info.get("home_page")]
                    if github_slug(u)), None)
    return PackageInfo(name=name, latest_version=info.get("version"), release_dates=dates,
                       deprecated=deprecated, repo_url=repo_url)


def get_npm_package(name: str) -> PackageInfo:
    """GET https://registry.npmjs.org/{name}"""
    data = _request_json("GET", "https://registry.npmjs.org/" + name.replace("/", "%2f"))
    latest = (data.get("dist-tags") or {}).get("latest")
    times = data.get("time") or {}
    dates = [d for k, v in times.items() if k not in ("created", "modified")
             for d in [parse_dt(v)] if d]
    deprecated = ((data.get("versions") or {}).get(latest) or {}).get("deprecated") if latest else None
    repo = data.get("repository")
    repo_url = repo.get("url") if isinstance(repo, dict) else repo if isinstance(repo, str) else None
    return PackageInfo(name=name, latest_version=latest, release_dates=dates,
                       deprecated=str(deprecated) if deprecated else None, repo_url=repo_url)


_SEVERITY = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MODERATE": "MEDIUM", "MEDIUM": "MEDIUM", "LOW": "LOW"}


def get_vulnerabilities(name: str, ecosystem: str, version: Optional[str]) -> List[Vulnerability]:
    """POST https://api.osv.dev/v1/query - known advisories for one package version."""
    payload: Dict[str, Any] = {"package": {"name": name, "ecosystem": ecosystem}}
    if version:
        payload["version"] = version
    data = _request_json("POST", "https://api.osv.dev/v1/query", json=payload)
    out = []
    for v in data.get("vulns") or []:
        if v.get("withdrawn"):
            continue
        raw = str((v.get("database_specific") or {}).get("severity", "")).upper()
        summary = (v.get("summary") or v.get("details") or "").strip().split("\n")[0][:160]
        out.append(Vulnerability(id=v.get("id", "?"), summary=summary, severity=_SEVERITY.get(raw, "UNKNOWN")))
    return out


def get_github_repo(repo_url: Optional[str]) -> Optional[RepoInfo]:
    """GET https://api.github.com/repos/{owner}/{repo} - only to detect archived repositories."""
    slug = github_slug(repo_url)
    if not slug:
        return None
    headers = {"Accept": "application/vnd.github+json"}
    if settings.GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {settings.GITHUB_TOKEN}"
    try:
        data = _request_json("GET", f"https://api.github.com/repos/{slug}", headers=headers)
    except RegistryError:
        return None  # optional signal - never fail the analysis because of it
    return RepoInfo(url=f"https://github.com/{slug}", archived=bool(data.get("archived")),
                    pushed_at=parse_dt(data.get("pushed_at")))
