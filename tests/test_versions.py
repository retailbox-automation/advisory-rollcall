"""Every required test case from the spec, plus the extras the work package lists."""

import pytest

from rollcall.models import AffectedRange
from rollcall.versions import (
    Version,
    check,
    in_range,
    parse_constraints,
    parse_version,
    patched_floor,
)

# Ranges of n8n advisory GHSA-2hp6-wg77-qcr7 (per the spec).
RANGES = [
    AffectedRange(package="n8n", ecosystem="npm", vulnerable_version_range="< 1.123.83", patched_versions=">= 1.123.83"),
    AffectedRange(package="n8n", ecosystem="npm", vulnerable_version_range="< 2.42.1", patched_versions=">= 2.42.1"),
    AffectedRange(package="n8n", ecosystem="npm", vulnerable_version_range="< 2.41.4", patched_versions=">= 2.41.4"),
]


def _range(vr: str, pv: str) -> AffectedRange:
    return AffectedRange(package="n8n", ecosystem="npm", vulnerable_version_range=vr, patched_versions=pv)


# --- parse_version -----------------------------------------------------------


def test_parse_exact():
    v = parse_version("2.41.5")
    assert v == Version(2, 41, 5)
    assert v.partial is False
    assert str(v) == "2.41.5"


def test_parse_v_prefix():
    assert parse_version("v2.41.5") == parse_version("2.41.5")
    assert parse_version("V2.41.5") == Version(2, 41, 5)


def test_parse_partial():
    assert parse_version("2.41") == Version(2, 41, 0)
    assert parse_version("2.41").partial is True
    assert parse_version("2") == Version(2, 0, 0)
    assert parse_version("2").partial is True
    assert parse_version("2.41.5").partial is False


def test_parse_prerelease():
    v = parse_version("1.0.0-beta.1")
    assert v.prerelease == ("beta", 1)
    assert v.partial is False
    assert str(v) == "1.0.0-beta.1"


def test_parse_unparseable():
    assert parse_version("banana") is None
    assert parse_version("") is None
    assert parse_version(None) is None
    assert parse_version("2.4x-ish") is None
    assert parse_version("< 2.0") is None


# --- ordering ------------------------------------------------------------------


def test_prerelease_ordering():
    assert parse_version("1.0.0-beta.1") < parse_version("1.0.0-beta.2")
    assert parse_version("1.0.0-beta.2") < parse_version("1.0.0-beta.11")  # numeric, not lexical
    assert parse_version("1.0.0-alpha") < parse_version("1.0.0-beta")
    assert parse_version("1.0.0-beta.1") < parse_version("1.0.0")  # pre-release < release
    assert parse_version("1.0.0") < parse_version("1.0.1")
    assert parse_version("1.0.0-rc.1") < parse_version("1.0.0-rc.1.1")  # more identifiers > fewer
    assert parse_version("1.0.0-1") < parse_version("1.0.0-alpha")  # numeric < alphanumeric


def test_partial_compares_as_zero_filled():
    assert parse_version("2.41") == parse_version("2.41.0")
    assert parse_version("2.41") < parse_version("2.41.1")


# --- constraints -------------------------------------------------------------


def test_parse_constraints_and_range():
    cs = parse_constraints(">= 2.0.0, < 2.8.4")
    assert cs == [(">=", Version(2, 0, 0)), ("<", Version(2, 8, 4))]
    assert in_range(parse_version("2.8.3"), ">= 2.0.0, < 2.8.4") is True
    assert in_range(parse_version("2.8.4"), ">= 2.0.0, < 2.8.4") is False
    assert in_range(parse_version("1.9.9"), ">= 2.0.0, < 2.8.4") is False


def test_parse_constraints_no_spaces():
    assert parse_constraints("<=2.38.2") == [("<=", Version(2, 38, 2))]


def test_parse_constraints_empty_and_none():
    assert parse_constraints(None) == []
    assert parse_constraints("") == []
    assert parse_constraints("   ") == []


def test_in_range_no_constraints_matches_all():
    assert in_range(parse_version("0.0.1"), None) is True
    assert in_range(parse_version("9.9.9"), "") is True


def test_parse_constraints_unparseable_segment_skipped():
    assert parse_constraints("< banana, >= 2.0.0") == [(">=", Version(2, 0, 0))]


# --- patched_floor ---------------------------------------------------------------


def test_patched_floor():
    assert patched_floor(">= 2.50.9") == Version(2, 50, 9)
    assert patched_floor(">=2.38.2") == Version(2, 38, 2)
    assert patched_floor("1.123.80") == Version(1, 123, 80)  # bare version seen in real advisories
    assert patched_floor(None) is None
    assert patched_floor("") is None
    assert patched_floor("junk") is None


# --- check: every required test case from the spec ------------------------------


@pytest.mark.parametrize(
    "version,vulnerable,fixed_in",
    [
        ("2.41.5", False, None),        # backport-patched on the 2.41 line
        ("2.41.3", True, "2.41.4"),
        ("2.42.0", True, "2.42.1"),
        ("2.43.0", False, None),        # outside all ranges
        ("1.123.90", False, None),      # backport-patched on the 1.123 line
        ("1.122.0", True, "1.123.83"),
        ("2.41", None, None),           # partial, ambiguous
    ],
)
def test_required_cases(version, vulnerable, fixed_in):
    result = check(version, RANGES)
    assert result.vulnerable is vulnerable
    assert result.fixed_in == fixed_in


def test_required_case_rules():
    assert "backport 2.41.4" in check("2.41.5", RANGES).rule
    assert check("2.43.0", RANGES).rule == "outside all ranges"
    assert check("2.41", RANGES).rule == "partial version, ambiguous"
    assert check("2.41.3", RANGES).rule == "inside vulnerable range"


def test_check_unparseable():
    result = check("we-never-wrote-it-down", RANGES)
    assert result.vulnerable is None
    assert result.fixed_in is None
    assert result.rule == "unparseable"
    assert check(None, RANGES).vulnerable is None


def test_check_partial_unambiguous():
    # 2.35.0 and 2.35.999 are both vulnerable with the same fix, so no ambiguity.
    result = check("2.35", RANGES)
    assert result.vulnerable is True
    assert result.fixed_in == "2.41.4"


def test_check_no_ranges():
    assert check("2.41.5", []).vulnerable is False


def test_check_range_without_bounds():
    # A range with no vulnerable_version_range matches everything.
    ranges = [_range(None, ">= 2.50.9")]
    result = check("2.41.5", ranges)
    assert result.vulnerable is True
    assert result.fixed_in == "2.50.9"


def test_check_fixed_in_prefers_same_release_line():
    ranges = [_range("< 2.42.1", ">= 2.42.1"), _range("< 2.41.4", ">= 2.41.4")]
    result = check("2.41.3", ranges)
    assert result.fixed_in == "2.41.4"  # not the farther 2.42.1


def test_check_no_patch_exists():
    ranges = [_range("< 2.42.1", None)]
    result = check("2.41.3", ranges)
    assert result.vulnerable is True
    assert result.fixed_in is None
