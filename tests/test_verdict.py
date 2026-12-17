"""Tests for rollcall.verdict — every row of the status and exploitability tables (pure)."""

from datetime import datetime, timezone

from rollcall.models import (
    Advisory,
    AffectedRange,
    Conditions,
    Evidence,
    Exposure,
    StackFact,
)
from rollcall.verdict import decide, exploitability

N8N_RANGES = [
    AffectedRange(
        package="n8n",
        ecosystem="npm",
        vulnerable_version_range="< 1.123.83",
        patched_versions=">= 1.123.83",
    ),
    AffectedRange(
        package="n8n",
        ecosystem="npm",
        vulnerable_version_range="< 2.42.1",
        patched_versions=">= 2.42.1",
    ),
    AffectedRange(
        package="n8n",
        ecosystem="npm",
        vulnerable_version_range="< 2.41.4",
        patched_versions=">= 2.41.4",
    ),
]

STAMP = datetime(2026, 12, 10, 8, 53, 9, tzinfo=timezone.utc)


def make_advisory(severity: str = "medium", ghsa_id: str = "GHSA-2hp6-wg77-qcr7") -> Advisory:
    return Advisory(
        ghsa_id=ghsa_id,
        cve_id=None,
        product="n8n",
        severity=severity,  # type: ignore[arg-type]
        cvss_score=6.5,
        summary="Source Control pull writes files outside the folder",
        description="A user who could push commits could overwrite files.",
        published_at=STAMP,
        updated_at=STAMP,
        url=f"https://github.com/n8n-io/n8n/security/advisories/{ghsa_id}",
        ranges=N8N_RANGES,
    )


def make_fact(
    *,
    version: str | None = "2.41.3",
    version_kind: str = "exact",
    hosting: str = "ours",
    host_label: str | None = "our Hetzner box",
    internet_exposed: bool | None = True,
    user_count: int | None = 4,
    owner_setup_pending: bool | None = None,
    quote: str = "We bumped their n8n to v2.41.3 on Tuesday.",
    doc_id: str = "2026-11-03_email.txt",
) -> StackFact:
    return StackFact(
        client_id="c017",
        product="n8n",
        version=version,
        version_kind=version_kind,  # type: ignore[arg-type]
        hosting=hosting,  # type: ignore[arg-type]
        host_label=host_label,
        exposure=Exposure(
            internet_exposed=internet_exposed,
            user_count=user_count,
            owner_setup_pending=owner_setup_pending,
        ),
        evidence=[Evidence(doc_id=doc_id, quote=quote)],
        verified=True,
    )


def make_cond(
    *,
    requires_login: str = "yes",
    min_role: str = "member",
    requires_feature: str | None = None,
    verified: bool = True,
) -> Conditions:
    return Conditions(
        ghsa_id="GHSA-2hp6-wg77-qcr7",
        requires_login=requires_login,  # type: ignore[arg-type]
        min_role=min_role,  # type: ignore[arg-type]
        requires_feature=requires_feature,
        one_liner="A logged-in member could overwrite files.",
        quote="A user who could push commits could overwrite files.",
        verified=verified,
    )


def joined(verdict) -> str:
    return " | ".join(verdict.reasons)


# --- status table --------------------------------------------------------------------


def test_vendor_cloud_is_vendor_managed():
    fact = make_fact(hosting="vendor_cloud", host_label="n8n Cloud")
    verdict = decide(fact, make_advisory(), make_cond())
    assert verdict.status == "VENDOR_MANAGED"
    assert verdict.exploitability == "UNKNOWN"
    assert verdict.fixed_in is None
    assert "vendor cloud" in joined(verdict)
    assert "status page" in joined(verdict)


def test_missing_version_is_check_version():
    fact = make_fact(version=None, version_kind="unknown", host_label="our Hetzner box")
    verdict = decide(fact, make_advisory(), make_cond())
    assert verdict.status == "CHECK_VERSION"
    assert verdict.exploitability == "UNKNOWN"
    assert verdict.version is None
    assert "no version recorded" in joined(verdict)
    assert "our Hetzner box" in joined(verdict)


def test_ambiguous_partial_version_is_check_version():
    fact = make_fact(version="2.41", quote="their n8n is on the 2.41 line")
    verdict = decide(fact, make_advisory(), make_cond())
    assert verdict.status == "CHECK_VERSION"
    assert verdict.version == "2.41"
    assert "ambiguous" in joined(verdict)


def test_vulnerable_version_is_affected_with_fixed_in_and_evidence_reason():
    fact = make_fact(version="2.41.3")
    verdict = decide(fact, make_advisory(), make_cond())
    assert verdict.status == "AFFECTED"
    assert verdict.fixed_in == "2.41.4"
    assert verdict.version == "2.41.3"
    assert "version 2.41.3 from 2026-11-03_email.txt" in verdict.reasons
    assert "fixed in 2.41.4" in joined(verdict)


def test_backport_patched_version_is_not_affected():
    # 2.41.5 is below 2.42.1 but at/above the 2.41 line patch 2.41.4.
    fact = make_fact(version="2.41.5", quote="We bumped their n8n to v2.41.5 on Tuesday.")
    verdict = decide(fact, make_advisory(), make_cond())
    assert verdict.status == "NOT_AFFECTED"
    assert verdict.exploitability == "UNKNOWN"
    assert verdict.fixed_in is None
    assert "version 2.41.5 from 2026-11-03_email.txt" in verdict.reasons
    assert "backport 2.41.4" in joined(verdict)


def test_version_outside_all_ranges_is_not_affected():
    fact = make_fact(version="2.43.0", quote="they run n8n 2.43.0")
    verdict = decide(fact, make_advisory(), make_cond())
    assert verdict.status == "NOT_AFFECTED"
    assert "outside all ranges" in joined(verdict)


def test_2_42_0_is_affected_fixed_in_2_42_1():
    fact = make_fact(version="2.42.0", quote="n8n 2.42.0")
    verdict = decide(fact, make_advisory(), make_cond())
    assert verdict.status == "AFFECTED"
    assert verdict.fixed_in == "2.42.1"


def test_1_122_0_is_affected_fixed_in_1_123_83():
    fact = make_fact(version="1.122.0", quote="n8n 1.122.0")
    verdict = decide(fact, make_advisory(), make_cond())
    assert verdict.status == "AFFECTED"
    assert verdict.fixed_in == "1.123.83"


def test_requires_feature_condition_is_cited_in_affected_reasons():
    fact = make_fact(version="2.41.3")
    cond = make_cond(requires_feature="n8n Assistant browser tools")
    verdict = decide(fact, make_advisory(), cond)
    assert verdict.status == "AFFECTED"
    assert "n8n Assistant browser tools" in joined(verdict)


def test_reason_without_version_in_quote_does_not_invent_a_doc():
    fact = make_fact(version="2.41.3", quote="We run n8n on our Hetzner box.")
    verdict = decide(fact, make_advisory(), make_cond())
    assert "version 2.41.3" in verdict.reasons
    assert not any(r.startswith("version 2.41.3 from ") for r in verdict.reasons)


# --- exploitability table ------------------------------------------------------------


def test_owner_setup_pending_is_high():
    fact = make_fact(owner_setup_pending=True, internet_exposed=False)
    verdict = decide(fact, make_advisory(), make_cond())
    assert verdict.status == "AFFECTED"
    assert verdict.exploitability == "HIGH"
    assert "owner account was never created" in joined(verdict)


def test_no_login_and_exposed_is_high():
    fact = make_fact(internet_exposed=True)
    cond = make_cond(requires_login="no", min_role="none")
    verdict = decide(fact, make_advisory(), cond)
    assert verdict.exploitability == "HIGH"
    assert "advisory says no login is needed" in joined(verdict)


def test_no_login_and_exposure_unknown_is_high():
    fact = make_fact(internet_exposed=None)
    cond = make_cond(requires_login="no", min_role="none")
    level, reasons = exploitability(fact, make_advisory(), cond)
    assert level == "HIGH"
    assert any("no login" in r for r in reasons)


def test_no_login_behind_vpn_steps_down_to_low():
    fact = make_fact(internet_exposed=False)
    cond = make_cond(requires_login="no", min_role="none")
    verdict = decide(fact, make_advisory(), cond)
    assert verdict.exploitability == "LOW"
    assert "one level down" in joined(verdict)


def test_no_login_behind_vpn_with_critical_is_medium():
    fact = make_fact(internet_exposed=False)
    cond = make_cond(requires_login="no", min_role="none")
    verdict = decide(fact, make_advisory(severity="critical"), cond)
    assert verdict.exploitability == "MEDIUM"


def test_login_required_with_one_user_is_low():
    fact = make_fact(user_count=1, internet_exposed=True)
    cond = make_cond(requires_login="yes", min_role="member")
    verdict = decide(fact, make_advisory(), cond)
    assert verdict.exploitability == "LOW"
    assert "advisory says a logged-in member is needed" in joined(verdict)
    assert "only one person has a login" in joined(verdict)


def test_admin_role_is_low():
    fact = make_fact(user_count=4, internet_exposed=True)
    cond = make_cond(requires_login="yes", min_role="admin")
    verdict = decide(fact, make_advisory(), cond)
    assert verdict.exploitability == "LOW"
    assert "logged-in admin" in joined(verdict)


def test_not_internet_exposed_steps_down_one_level():
    fact = make_fact(user_count=4, internet_exposed=False)
    cond = make_cond(requires_login="yes", min_role="member")
    verdict = decide(fact, make_advisory(severity="medium"), cond)
    assert verdict.exploitability == "LOW"
    assert "one level down" in joined(verdict)


def test_not_internet_exposed_steps_critical_down_to_medium():
    fact = make_fact(user_count=4, internet_exposed=False)
    cond = make_cond(requires_login="yes", min_role="member")
    verdict = decide(fact, make_advisory(severity="critical"), cond)
    assert verdict.exploitability == "MEDIUM"


def test_critical_severity_steps_up_to_high():
    fact = make_fact(user_count=4, internet_exposed=True)
    cond = make_cond(requires_login="yes", min_role="member")
    verdict = decide(fact, make_advisory(severity="critical"), cond)
    assert verdict.exploitability == "HIGH"
    assert "critical" in joined(verdict)


def test_default_exploitability_is_medium():
    fact = make_fact(user_count=4, internet_exposed=True)
    cond = make_cond(requires_login="yes", min_role="member")
    verdict = decide(fact, make_advisory(severity="medium"), cond)
    assert verdict.exploitability == "MEDIUM"
    assert "advisory says a logged-in member is needed" in joined(verdict)


def test_missing_conditions_gives_unknown_exploitability():
    fact = make_fact(user_count=4, internet_exposed=True)
    verdict = decide(fact, make_advisory(), None)
    assert verdict.status == "AFFECTED"
    assert verdict.exploitability == "UNKNOWN"
    assert "login requirement unknown" in joined(verdict)


def test_unknown_login_requirement_gives_unknown_exploitability():
    fact = make_fact(user_count=4, internet_exposed=True)
    cond = make_cond(requires_login="unknown", min_role="unknown")
    verdict = decide(fact, make_advisory(), cond)
    assert verdict.exploitability == "UNKNOWN"


def test_unknown_exposure_gives_unknown_exploitability():
    fact = make_fact(user_count=4, internet_exposed=None)
    cond = make_cond(requires_login="yes", min_role="member")
    verdict = decide(fact, make_advisory(), cond)
    assert verdict.exploitability == "UNKNOWN"
    assert "internet exposure unknown" in joined(verdict)


def test_exploitability_returns_reasons_tuple():
    fact = make_fact(owner_setup_pending=True)
    level, reasons = exploitability(fact, make_advisory(), make_cond())
    assert level == "HIGH"
    assert reasons and "owner account was never created" in reasons[0]
