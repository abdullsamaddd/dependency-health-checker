"""Parse package.json and requirements.txt into Dependency objects."""
from __future__ import annotations

import json
import re
from typing import List

from .data import Dependency

PYPI = "PyPI"
NPM = "npm"

_REQ_RE = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(.*)$")
_PIN_RE = re.compile(r"(?<![=!<>~])==\s*([A-Za-z0-9_.!+-]+)$")
_SEMVER_RE = re.compile(r"^=?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$")
_NPM_SKIP = ("git", "http:", "https:", "file:", "link:", "workspace:", "npm:", "github:",
             "gitlab:", "bitbucket:", "portal:", "patch:")


class ManifestError(ValueError):
    """The manifest could not be understood."""


def normalize_pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_requirements(text: str) -> List[Dependency]:
    deps, seen = [], set()
    for raw in text.splitlines():
        line = raw.strip().rstrip("\\").strip()
        if not line or line.startswith(("#", "-")):
            continue  # blanks, comments, -r / -e / --index-url / --hash
        line = re.split(r"\s+#", line)[0]
        line = line.split(";")[0].strip()  # environment markers
        line = line.split(" --")[0].strip()
        if not line or "://" in line or "@" in line or line.startswith((".", "/")):
            continue  # URLs, direct references, local paths
        m = _REQ_RE.match(line)
        if not m:
            continue
        name = normalize_pypi_name(m.group(1))
        if name in seen:
            continue
        seen.add(name)
        spec = m.group(2).replace(" ", "")
        pin = _PIN_RE.search(spec)
        pinned = pin.group(1) if pin and "*" not in pin.group(1) else None
        deps.append(Dependency(name=name, ecosystem=PYPI, spec=spec, pinned=pinned))
    return deps


def parse_package_json(text: str, include_dev: bool = True) -> List[Dependency]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ManifestError(f"That doesn't look like valid JSON ({exc.msg} at line {exc.lineno}).") from exc
    if not isinstance(data, dict):
        raise ManifestError("package.json must be a JSON object.")

    sections = [("dependencies", False), ("optionalDependencies", False)]
    if include_dev:
        sections.append(("devDependencies", True))

    deps, seen = [], set()
    for key, is_dev in sections:
        block = data.get(key) or {}
        if not isinstance(block, dict):
            continue
        for name, spec in block.items():
            spec = str(spec).strip()
            if name in seen or spec.startswith(_NPM_SKIP) or "/" in spec:
                continue  # not a plain registry dependency
            seen.add(name)
            m = _SEMVER_RE.match(spec)
            deps.append(Dependency(name=name, ecosystem=NPM, spec=spec,
                                   pinned=m.group(1) if m else None, dev=is_dev))
    return deps


def detect_source_type(text: str, filename: str = "") -> str:
    """Return 'package.json' or 'requirements.txt'. Filename wins; otherwise sniff the content."""
    lowered = filename.lower()
    if lowered.endswith(".json"):
        return "package.json"
    if lowered.endswith(".txt"):
        return "requirements.txt"
    return "package.json" if text.lstrip().startswith("{") else "requirements.txt"


def parse_manifest(text: str, source_type: str, include_dev: bool = True) -> List[Dependency]:
    if source_type == "package.json":
        return parse_package_json(text, include_dev=include_dev)
    return parse_requirements(text)
