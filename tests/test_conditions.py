"""Tests for rollcall.conditions — offline (FakeNexus, in-memory store)."""

from datetime import datetime, timezone

from rollcall.conditions import build_messages, get_conditions, verify
from rollcall.models import Advisory, AffectedRange
from rollcall.nexus import FakeNexus
from rollcall.store import Store

DESCRIPTION = (
    "## Impact\n\n"
    "When n8n pulled from a Git repository, a user who could push commits could overwrite files. "
    "Exploitation required Source Control to be enabled and a logged-in member account.\n\n"
    "## Patches\n\n"
    "The issue has been fixed in n8n versions 2.41.4 and 2.42.1."
)
SUMMARY = "Source Control pull writes files outside the folder"
QUOTE = "Exploitation required Source Control to be enabled and a logged-in member account."


def make_advisory(ghsa_id: str = "GHSA-2hp6-wg77-qcr7", updated_at: datetime | None = None) -> Advisory:
    stamp = updated_at or datetime(2026, 12, 10, 8, 53, 9, tzinfo=timezone.utc)
    return Advisory(
        ghsa_id=ghsa_id,
        cve_id=None,
        product="n8n",
        severity="medium",
        cvss_score=6.5,
        summary=SUMMARY,
        description=DESCRIPTION,
        published_at=datetime(2026, 12, 10, 8, 53, 9, tzinfo=timezone.utc),
        updated_at=stamp,
        url=f"https://github.com/n8n-io/n8n/security/advisories/{ghsa_id}",
        ranges=[
            AffectedRange(
                package="n8n",
                ecosystem="npm",
                vulnerable_version_range="< 2.42.1",
                patched_versions=">= 2.42.1",
            )
        ],
    )


def cond_dict(**overrides):
    base = {
        "requires_login": "yes",
        "min_role": "member",
        "requires_feature": None,
        "one_liner": "A logged-in member could overwrite files outside the Source Control folder.",
        "quote": QUOTE,
    }
    base.update(overrides)
    return base


# --- build_messages ------------------------------------------------------------------


def test_build_messages_has_roles_summary_description_and_rules():
    messages = build_messages(make_advisory())
    assert [m["role"] for m in messages] == ["system", "user"]
    system, user = messages[0]["content"], messages[1]["content"]
    assert "requires_login" in system and "min_role" in system
    assert "one_liner" in system and "160" in system
    assert "RCE" in system  # explains the jargon rule
    assert "verbatim" in system
    assert SUMMARY in user
    assert "Exploitation required Source Control" in user
    assert '"quote"' in system


# --- verify --------------------------------------------------------------------------


def test_verify_accepts_verbatim_quote_from_description():
    cond = verify(cond_dict(), make_advisory())
    assert cond.verified is True
    assert cond.ghsa_id == "GHSA-2hp6-wg77-qcr7"
    assert cond.requires_login == "yes"
    assert cond.min_role == "member"
    assert cond.requires_feature is None
    assert cond.quote == QUOTE


def test_verify_normalises_quote_case_and_whitespace():
    messy = "  exploitation   REQUIRED source control to be enabled and a logged-in member account. "
    cond = verify(cond_dict(quote=messy), make_advisory())
    assert cond.verified is True


def test_verify_quote_from_summary_is_accepted():
    cond = verify(cond_dict(quote=SUMMARY.lower()), make_advisory())
    assert cond.verified is True


def test_verify_failed_quote_forces_requires_login_unknown_but_keeps_other_fields():
    cond = verify(cond_dict(quote="This sentence is not in the advisory."), make_advisory())
    assert cond.verified is False
    assert cond.requires_login == "unknown"
    assert cond.min_role == "member"  # fields are kept, only requires_login is forced
    assert cond.one_liner  # still present


def test_verify_empty_quote_is_unverified():
    cond = verify(cond_dict(quote="   "), make_advisory())
    assert cond.verified is False
    assert cond.requires_login == "unknown"


def test_verify_clamps_invalid_enums_to_unknown():
    cond = verify(
        cond_dict(requires_login="maybe", min_role="superuser", quote=QUOTE), make_advisory()
    )
    assert cond.requires_login == "unknown"
    assert cond.min_role == "unknown"
    assert cond.verified is True


def test_verify_accepts_valid_enum_values():
    for login in ("yes", "no", "unknown"):
        cond = verify(cond_dict(requires_login=login, quote=QUOTE), make_advisory())
        assert cond.requires_login == login
    for role in ("none", "member", "admin", "unknown"):
        cond = verify(cond_dict(min_role=role, quote=QUOTE), make_advisory())
        assert cond.min_role == role


def test_verify_feature_parsing():
    assert verify(cond_dict(requires_feature="n8n Assistant browser tools"), make_advisory()).requires_feature == (
        "n8n Assistant browser tools"
    )
    for empty in (None, "", "none", "null", "N/A"):
        assert verify(cond_dict(requires_feature=empty), make_advisory()).requires_feature is None


def test_verify_truncates_one_liner_to_160_chars():
    long_line = "x" * 250
    cond = verify(cond_dict(one_liner=long_line), make_advisory())
    assert len(cond.one_liner) == 160


def test_verify_falls_back_to_summary_when_one_liner_missing():
    cond = verify(cond_dict(one_liner=""), make_advisory())
    assert cond.one_liner == SUMMARY[:160]


# --- get_conditions + cache ----------------------------------------------------------


async def test_get_conditions_calls_nexus_and_sets_served_model():
    advisory = make_advisory()
    nexus = FakeNexus({"conditions": cond_dict()})
    cond = await get_conditions(advisory, nexus, run_id="run-1")
    assert cond.verified is True
    assert cond.served_model == "fake"
    assert len(nexus.calls) == 1
    assert nexus.calls[0].purpose == "conditions"
    assert nexus.calls[0].ghsa_id == advisory.ghsa_id
    assert nexus.requests[0]["session_id"] == "run-1"


async def test_get_conditions_uses_store_cache_keyed_by_ghsa_and_updated_at():
    advisory = make_advisory()
    store = Store(":memory:")
    nexus = FakeNexus({"conditions": cond_dict()})

    first = await get_conditions(advisory, nexus, store=store, run_id="run-1")
    second = await get_conditions(advisory, nexus, store=store, run_id="run-1")

    assert len(nexus.requests) == 1
    assert second.ghsa_id == first.ghsa_id
    assert second.requires_login == first.requires_login
    assert second.served_model == "fake"
    store.close()


async def test_get_conditions_recomputes_when_advisory_updated_at_changes():
    store = Store(":memory:")
    nexus = FakeNexus(
        {
            "conditions": [
                cond_dict(requires_login="yes", min_role="member"),
                cond_dict(requires_login="no", min_role="none"),
            ]
        }
    )
    old = make_advisory(updated_at=datetime(2026, 12, 10, tzinfo=timezone.utc))
    new = make_advisory(updated_at=datetime(2026, 12, 16, tzinfo=timezone.utc))

    await get_conditions(old, nexus, store=store)
    cached = await get_conditions(old, nexus, store=store)
    refreshed = await get_conditions(new, nexus, store=store)

    assert len(nexus.requests) == 2
    assert cached.requires_login == "yes"
    assert refreshed.requires_login == "no"
    store.close()
