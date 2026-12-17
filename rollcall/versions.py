"""Version parsing and backport-aware vulnerability check (pure, no I/O).

Vendor advisories list one vulnerable range per release line (e.g. ``< 2.42.1``,
``< 2.41.4``, ``< 1.123.83``). A naive "matches any range" check marks a
backport-patched release such as 2.41.5 as vulnerable, because 2.41.5 is still
below 2.42.1. ``check`` therefore looks at the patched floors across all ranges:
a version at or above a patch on its own ``(major, minor)`` line is safe.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import total_ordering
from typing import Iterable

from .models import AffectedRange

_VERSION_RE = re.compile(
    r"^[vV]?(\d+)"
    r"(?:\.(\d+))?"
    r"(?:\.(\d+))?"
    r"(?:-([0-9A-Za-z][0-9A-Za-z.\-]*))?"
    r"(?:\+[0-9A-Za-z.\-]+)?$"
)

_CONSTRAINT_RE = re.compile(r"^(>=|<=|>|<|=)?\s*(.+)$")


@total_ordering
@dataclass(frozen=True)
class Version:
    """A semantic version. Missing parts become 0; ``partial`` records that they were missing."""

    major: int
    minor: int = 0
    patch: int = 0
    prerelease: tuple[int | str, ...] = ()
    partial: bool = field(default=False, compare=False)
    nparts: int = field(default=3, compare=False, repr=False)

    def __str__(self) -> str:
        text = f"{self.major}.{self.minor}.{self.patch}"
        if self.prerelease:
            text += "-" + ".".join(str(p) for p in self.prerelease)
        return text

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        a = (self.major, self.minor, self.patch)
        b = (other.major, other.minor, other.patch)
        if a != b:
            return a < b
        return _prerelease_lt(self.prerelease, other.prerelease)


def _prerelease_lt(a: tuple[int | str, ...], b: tuple[int | str, ...]) -> bool:
    """Semver pre-release order: a release (no pre-release) sorts after any pre-release."""
    if a == b:
        return False
    if not a:
        return False  # release > pre-release
    if not b:
        return True
    for x, y in zip(a, b):
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return x < y
        if isinstance(x, int):
            return True  # numeric identifiers sort before alphanumeric ones
        if isinstance(y, int):
            return False
        return x < y
    return len(a) < len(b)


def _parse_prerelease(text: str | None) -> tuple[int | str, ...]:
    if not text:
        return ()
    parts: list[int | str] = []
    for part in text.split("."):
        if not part:
            continue
        parts.append(int(part) if part.isdigit() else part)
    return tuple(parts)


def parse_version(s: str | None) -> Version | None:
    """Parse ``2.41.5``, ``v2.41.5``, ``2.41``, ``2`` or ``1.0.0-beta.1``. Return None if unparseable."""
    if not s or not isinstance(s, str):
        return None
    match = _VERSION_RE.match(s.strip())
    if not match:
        return None
    major_s, minor_s, patch_s, pre_s = match.groups()
    nparts = 1 + (minor_s is not None) + (patch_s is not None)
    return Version(
        major=int(major_s),
        minor=int(minor_s) if minor_s is not None else 0,
        patch=int(patch_s) if patch_s is not None else 0,
        prerelease=_parse_prerelease(pre_s),
        partial=nparts < 3,
        nparts=nparts,
    )


def parse_constraints(range_str: str | None) -> list[tuple[str, Version]]:
    """Parse a comma-separated AND of ``<``, ``<=``, ``>``, ``>=``, ``=`` constraints.

    ``None`` / empty means no constraint (empty list). A bare version is treated as ``=``.
    Unparseable segments are ignored.
    """
    if not range_str or not range_str.strip():
        return []
    constraints: list[tuple[str, Version]] = []
    for raw in range_str.split(","):
        piece = raw.strip()
        if not piece:
            continue
        match = _CONSTRAINT_RE.match(piece)
        if not match:
            continue
        op = match.group(1) or "="
        version = parse_version(match.group(2))
        if version is None:
            continue
        constraints.append((op, version))
    return constraints


def _satisfies(v: Version, op: str, bound: Version) -> bool:
    if op == "<":
        return v < bound
    if op == "<=":
        return v <= bound
    if op == ">":
        return v > bound
    if op == ">=":
        return v >= bound
    if op == "=":
        return v == bound
    return False


def in_range(v: Version, range_str: str | None) -> bool:
    """True when ``v`` satisfies every constraint in ``range_str`` (no constraint matches all)."""
    constraints = parse_constraints(range_str)
    return all(_satisfies(v, op, bound) for op, bound in constraints)


def patched_floor(patched_versions: str | None) -> Version | None:
    """Return the patch version named by ``patched_versions`` (``">= 2.50.9"`` → 2.50.9), else None."""
    floors = [version for _, version in parse_constraints(patched_versions)]
    return min(floors) if floors else None


@dataclass
class CheckResult:
    vulnerable: bool | None
    fixed_in: str | None
    rule: str


def _bounds(v: Version) -> tuple[Version, Version]:
    """Low and high exact versions for a partial version (``2.41`` → 2.41.0 and 2.41.999)."""
    low = Version(v.major, v.minor, v.patch, v.prerelease)
    if v.nparts <= 1:
        high = Version(v.major, 999, 999, v.prerelease)
    elif v.nparts == 2:
        high = Version(v.major, v.minor, 999, v.prerelease)
    else:
        high = low
    return low, high


def _decide(v: Version, ranges: Iterable[AffectedRange]) -> CheckResult:
    """Vulnerability answer for an exact (non-partial) version."""
    ranges = list(ranges)
    floors: list[Version] = []
    for r in ranges:
        floor = patched_floor(getattr(r, "patched_versions", None))
        if floor is not None:
            floors.append(floor)

    inside = any(in_range(v, getattr(r, "vulnerable_version_range", None)) for r in ranges)
    if not inside:
        return CheckResult(False, None, "outside all ranges")

    line = (v.major, v.minor)
    same_line_patches = [p for p in floors if (p.major, p.minor) == line and v >= p]
    if same_line_patches:
        patch = min(same_line_patches)
        return CheckResult(False, None, f"patched on its release line (backport {patch})")

    greater = sorted(p for p in floors if p > v)
    same_line_greater = [p for p in greater if (p.major, p.minor) == line]
    fixed = same_line_greater[0] if same_line_greater else (greater[0] if greater else None)
    return CheckResult(True, str(fixed) if fixed is not None else None, "inside vulnerable range")


def check(version_str: str | None, ranges: list[AffectedRange]) -> CheckResult:
    """Backport-aware vulnerability check of ``version_str`` against an advisory's ranges."""
    v = parse_version(version_str)
    if v is None:
        return CheckResult(None, None, "unparseable")
    if v.partial:
        low, high = _bounds(v)
        low_result = _decide(low, ranges)
        high_result = _decide(high, ranges)
        if (low_result.vulnerable, low_result.fixed_in) != (
            high_result.vulnerable,
            high_result.fixed_in,
        ):
            return CheckResult(None, None, "partial version, ambiguous")
        return low_result
    return _decide(v, ranges)
