"""Strict package identity, ecosystem, and SemVer/PEP440 version-range matcher.

Never marks software vulnerable based solely on substring name resemblance.
"""

from __future__ import annotations

import re
from typing import Any

from packaging.version import InvalidVersion, Version

_PEP503_RE = re.compile(r"[-_.]+")
_VER_TOKEN_RE = re.compile(r"(\d+|[a-zA-Z]+)")

_ECOSYSTEM_SOURCE_MAP: dict[str, str] = {
    "windows_registry": "WINDOWS",
    "msi": "WINDOWS",
    "dpkg": "LINUX",
    "rpm": "LINUX",
    "apk": "LINUX",
    "pypi": "PYPI",
    "npm": "NPM",
    "os_package": "ANY",
}


def map_package_source_to_ecosystem(package_source: str, os_family: str = "") -> str:
    src = (package_source or "").strip().lower()
    if src in _ECOSYSTEM_SOURCE_MAP and _ECOSYSTEM_SOURCE_MAP[src] != "ANY":
        return _ECOSYSTEM_SOURCE_MAP[src]
    fam = (os_family or "").strip().upper()
    if fam in {"WINDOWS", "LINUX"}:
        return fam
    return "ANY"


def normalize_package_name(name: str, ecosystem: str = "ANY") -> str:
    clean = (name or "").strip().lower()
    if ecosystem.upper() == "PYPI":
        return _PEP503_RE.sub("-", clean)
    return clean


def _parse_version_tuple(raw: str) -> tuple[Any, ...] | None:
    s = (raw or "").strip()
    if not s or s.lower() in {"unknown", "n/a", "none", "*"}:
        return None
    try:
        v = Version(s)
        return ("pep440", v)
    except InvalidVersion:
        tokens = _VER_TOKEN_RE.findall(s)
        if not tokens:
            return None
        parsed: list[tuple[int, int | str]] = []
        for t in tokens:
            if t.isdigit():
                parsed.append((0, int(t)))
            else:
                parsed.append((1, t.lower()))
        return ("tok", tuple(parsed))


def compare_versions(a: str, b: str) -> int | None:
    """Compare two version strings deterministically; returns -1, 0, 1 or None if incomparable."""
    pa = _parse_version_tuple(a)
    pb = _parse_version_tuple(b)
    if pa is None or pb is None:
        return None
    if pa[0] == "pep440" and pb[0] == "pep440":
        if pa[1] < pb[1]:
            return -1
        if pa[1] > pb[1]:
            return 1
        return 0
    ta = _parse_fallback_tokens(a)
    tb = _parse_fallback_tokens(b)
    for x, y in zip(ta, tb, strict=False):
        if x != y:
            return -1 if x < y else 1
    if len(ta) < len(tb):
        return -1
    if len(ta) > len(tb):
        return 1
    return 0


def _parse_fallback_tokens(raw: str) -> list[tuple[int, int | str]]:
    out: list[tuple[int, int | str]] = []
    for tok in _VER_TOKEN_RE.findall(raw.strip()):
        if tok.isdigit():
            out.append((0, int(tok)))
        else:
            out.append((1, tok.lower()))
    return out


def is_package_vulnerable(
    *,
    installed_name: str,
    installed_version: str,
    installed_ecosystem: str,
    advisory_package: str,
    advisory_ecosystem: str,
    affected_gte: str | None = None,
    affected_lt: str | None = None,
    fixed_version: str | None = None,
) -> bool:
    """Determine strict vulnerability applicability (exact identity + ecosystem + version range)."""
    adv_eco = (advisory_ecosystem or "ANY").upper()
    inst_eco = (installed_ecosystem or "ANY").upper()
    if adv_eco != "ANY" and inst_eco != "ANY" and adv_eco != inst_eco:
        return False

    # Reject substring / prefix / lookalike product names strictly
    if normalize_package_name(installed_name, adv_eco) != normalize_package_name(
        advisory_package, adv_eco
    ):
        return False

    if _parse_version_tuple(installed_version) is None:
        return False

    if fixed_version:
        cmp_fix = compare_versions(installed_version, fixed_version)
        if cmp_fix is None or cmp_fix >= 0:
            return False

    if affected_gte:
        cmp_min = compare_versions(installed_version, affected_gte)
        if cmp_min is None or cmp_min < 0:
            return False

    if affected_lt:
        cmp_max = compare_versions(installed_version, affected_lt)
        if cmp_max is None or cmp_max >= 0:
            return False

    return bool(affected_lt or fixed_version)


def compute_vulnerability_priority(
    *, cvss_score: float, epss_score: float, is_kev: bool, asset_criticality: str
) -> float:
    """Compute transparent [0, 100] risk priority combining CVSS, EPSS, KEV, and criticality."""
    crit_mult = {
        "CRITICAL": 1.25,
        "HIGH": 1.12,
        "MEDIUM": 1.0,
        "LOW": 0.85,
    }.get((asset_criticality or "MEDIUM").upper(), 1.0)
    base = (min(10.0, max(0.0, cvss_score)) * 7.0) + (min(1.0, max(0.0, epss_score)) * 18.0)
    kev_boost = 15.0 if is_kev else 0.0
    return round(min(100.0, (base + kev_boost) * crit_mult), 2)
