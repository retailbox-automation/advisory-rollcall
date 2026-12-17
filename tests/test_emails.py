"""Tests for rollcall.emails — prompt, number check and regeneration (offline, FakeNexus)."""

from datetime import datetime, timezone

from rollcall.emails import allowed_tokens, build_messages, check, draft_email
from rollcall.models import (
    Advisory,
    AffectedRange,
    Client,
    Doc,
    EmailDraft,
    Evidence,
    Exposure,
    StackFact,
    Verdict,
)
from rollcall.nexus import FakeNexus

STAMP = datetime(2026, 12, 10, 8, 53, 9, tzinfo=timezone.utc)


def make_client() -> Client:
    return Client(
        client_id="c017",
        name="Brightline Dental",
        docs=[
            Doc(
                doc_id="2026-11-03_email.txt",
                date=datetime(2026, 11, 3).date(),
                kind="email",
                text="We bumped their n8n to 2.41.3.",
            )
        ],
    )


def make_fact() -> StackFact:
    return StackFact(
        client_id="c017",
        product="n8n",
        version="2.41.3",
        version_kind="exact",
        hosting="ours",
        host_label="our Hetzner box",
        exposure=Exposure(internet_exposed=True, user_count=4),
        evidence=[Evidence(doc_id="2026-11-03_email.txt", quote="We bumped their n8n to 2.41.3.")],
        verified=True,
    )


def make_advisory() -> Advisory:
    return Advisory(
        ghsa_id="GHSA-2hp6-wg77-qcr7",
        cve_id=None,
        product="n8n",
        severity="medium",
        cvss_score=6.5,
        summary="Source Control pull writes files outside the folder",
        description="A user who could push commits could overwrite files.",
        published_at=STAMP,
        updated_at=STAMP,
        url="https://github.com/n8n-io/n8n/security/advisories/GHSA-2hp6-wg77-qcr7",
        ranges=[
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
        ],
    )


def make_verdict() -> Verdict:
    return Verdict(
        client_id="c017",
        product="n8n",
        ghsa_id="GHSA-2hp6-wg77-qcr7",
        status="AFFECTED",
        exploitability="MEDIUM",
        version="2.41.3",
        fixed_in="2.41.4",
        reasons=["version 2.41.3 from 2026-11-03_email.txt"],
    )


GOOD_DRAFT = {
    "subject": "An n8n security update for Brightline Dental",
    "body": (
        "Hello,\n\n"
        "The n8n team published a security advisory (GHSA-2hp6-wg77-qcr7) for a flaw that lets "
        "someone with access overwrite files outside the Source Control folder. Your n8n is on "
        "version 2.41.3, which is affected. The fixed version is 2.41.4.\n\n"
        "We will schedule the update this week and confirm once it is done.\n\n"
        "— Harbor & Pine Automation"
    ),
}


# --- build_messages ------------------------------------------------------------------


def test_build_messages_contains_client_issues_and_tone_rules():
    messages = build_messages(
        "Brightline Dental", [make_verdict()], [make_fact()], [make_advisory()]
    )
    assert [m["role"] for m in messages] == ["system", "user"]
    system, user = messages[0]["content"], messages[1]["content"]
    assert "120 words" in system
    assert "at most two advisory ids" in system
    assert "and N more" in system
    assert "Lead with what it means for this client" in system
    assert "what we will do and when" in system
    assert "— Harbor & Pine Automation" in system
    assert "RCE" in system  # jargon example
    assert "Never state calendar dates, weekdays, clock times or time zones" in system
    assert "relative timing" in system
    assert "Never promise a maintenance window" in system
    assert "Brightline Dental" in user
    assert "GHSA-2hp6-wg77-qcr7" in user
    assert "2.41.3" in user and "2.41.4" in user
    assert "AFFECTED" in user


# --- allowed_tokens + check ----------------------------------------------------------


def test_allowed_tokens_collects_versions_fixed_in_and_ghsa_ids():
    tokens = allowed_tokens([make_fact()], [make_verdict()], [make_advisory()])
    assert "2.41.3" in tokens
    assert "2.41.4" in tokens
    assert "ghsa-2hp6-wg77-qcr7" in tokens


def test_check_clean_draft_has_no_problems():
    allowed = allowed_tokens([make_fact()], [make_verdict()], [make_advisory()])
    assert check(GOOD_DRAFT, allowed) == []


def test_check_accepts_email_draft_model():
    allowed = allowed_tokens([make_fact()], [make_verdict()], [make_advisory()])
    draft = EmailDraft(client_id="c017", subject="Hi", body=GOOD_DRAFT["body"], checked=True)
    assert check(draft, allowed) == []


def test_check_flags_unknown_version_in_body_and_subject():
    allowed = allowed_tokens([make_fact()], [make_verdict()], [make_advisory()])
    draft = {
        "subject": "Urgent: upgrade to 9.9.9",
        "body": "Your n8n on 2.41.3 should move to 3.0.0 now.",
    }
    problems = check(draft, allowed)
    assert any("9.9.9" in p and "subject" in p for p in problems)
    assert any("3.0.0" in p and "body" in p for p in problems)
    assert len(problems) == 2


def test_check_flags_unknown_ghsa_id():
    allowed = allowed_tokens([make_fact()], [make_verdict()], [make_advisory()])
    draft = {
        "subject": "Security update",
        "body": "See GHSA-zzzz-yyyy-xxxx for details.",
    }
    problems = check(draft, allowed)
    assert len(problems) == 1
    assert "GHSA-ZZZZ-YYYY-XXXX" in problems[0]


def test_check_accepts_short_two_part_version_from_fixed_in():
    allowed = allowed_tokens([make_fact()], [make_verdict()], [make_advisory()])
    draft = {"subject": "Update", "body": "We will move you to 2.41.4 soon."}
    assert check(draft, allowed) == []


def test_check_allows_summarising_unmentioned_advisory_ids_as_and_n_more():
    advisories = [make_advisory()]
    for suffix in ("aaaa-bbbb-cccc", "dddd-eeee-ffff", "gggg-hhhh-iiii"):
        extra = make_advisory().model_copy(update={"ghsa_id": "GHSA-" + suffix})
        advisories.append(extra)
    verdicts = [
        make_verdict(),
        *[
            make_verdict().model_copy(update={"ghsa_id": a.ghsa_id})
            for a in advisories[1:]
        ],
    ]
    allowed = allowed_tokens([make_fact()], verdicts, advisories)
    draft = {
        "subject": "Security update for Brightline Dental",
        "body": (
            "Your n8n 2.41.3 is affected by a security issue (GHSA-2hp6-wg77-qcr7) and 3 more. "
            "We will update it to 2.41.4 this week."
        ),
    }
    assert check(draft, allowed) == []


def test_check_flags_month_names_in_body_and_subject():
    allowed = allowed_tokens([make_fact()], [make_verdict()], [make_advisory()])
    draft = {
        "subject": "June security update",
        "body": "We will upgrade it on 12 June or in Dec.",
    }
    problems = check(draft, allowed)
    assert any("June" in p and "subject" in p for p in problems)
    assert any("June" in p and "body" in p for p in problems)
    assert any("Dec" in p and "body" in p for p in problems)


def test_check_flags_weekday_names():
    allowed = allowed_tokens([make_fact()], [make_verdict()], [make_advisory()])
    draft = {
        "subject": "Security update",
        "body": "We will upgrade it on Thursday between 02:00 and 04:00 UTC.",
    }
    problems = check(draft, allowed)
    assert any("Thursday" in p for p in problems)


def test_check_flags_clock_times():
    allowed = allowed_tokens([make_fact()], [make_verdict()], [make_advisory()])
    draft = {"subject": "Security update", "body": "The window starts at 02:00 UTC."}
    problems = check(draft, allowed)
    assert any("02:00" in p for p in problems)


def test_check_flags_iso_dates():
    allowed = allowed_tokens([make_fact()], [make_verdict()], [make_advisory()])
    draft = {"subject": "Security update", "body": "We will act on 2026-12-17."}
    problems = check(draft, allowed)
    assert any("2026-12-17" in p for p in problems)


def test_check_flags_slash_dates():
    allowed = allowed_tokens([make_fact()], [make_verdict()], [make_advisory()])
    draft = {
        "subject": "Security update",
        "body": "We will act on 12/17 or 12/17/2026.",
    }
    problems = check(draft, allowed)
    assert any("12/17/2026" in p for p in problems)
    assert any('"12/17"' in p for p in problems)


def test_check_allows_relative_timing_words():
    allowed = allowed_tokens([make_fact()], [make_verdict()], [make_advisory()])
    draft = {
        "subject": "Security update",
        "body": "We will update it within two business days and confirm this week.",
    }
    assert check(draft, allowed) == []


def test_check_does_not_flag_month_inside_another_word():
    allowed = allowed_tokens([make_fact()], [make_verdict()], [make_advisory()])
    draft = {"subject": "Update", "body": "The Januarys and Marches are not words here."}
    # Whole-word month names only: "Januarys"/"Marches" are not month names.
    assert check(draft, allowed) == []


# --- draft_email ---------------------------------------------------------------------


async def test_draft_email_clean_draft_makes_one_call():
    nexus = FakeNexus({"email": GOOD_DRAFT})
    draft = await draft_email(
        make_client(), [make_verdict()], [make_fact()], [make_advisory()], nexus, run_id="run-1"
    )
    assert draft.checked is True
    assert draft.problems == []
    assert draft.subject == GOOD_DRAFT["subject"]
    assert draft.served_model == "fake"
    assert len(nexus.requests) == 1
    request = nexus.requests[0]
    assert request["purpose"] == "email"
    assert request["client_id"] == "c017"
    assert request["session_id"] == "run-1"
    assert request["end_user_id"].startswith("client-")


async def test_draft_email_regenerates_once_with_exact_problems():
    bad = {
        "subject": "Upgrade to 9.9.9",
        "body": "You are affected by GHSA-zzzz-yyyy-xxxx on version 2.41.3.",
    }
    nexus = FakeNexus({"email": [bad, GOOD_DRAFT]})
    draft = await draft_email(
        make_client(), [make_verdict()], [make_fact()], [make_advisory()], nexus, run_id="run-1"
    )
    assert draft.checked is True
    assert draft.problems == []
    assert draft.subject == GOOD_DRAFT["subject"]
    assert len(nexus.requests) == 2
    repair_messages = nexus.requests[1]["messages"]
    repair_prompt = repair_messages[-1]["content"]
    assert "9.9.9" in repair_prompt
    assert "GHSA-ZZZZ-YYYY-XXXX" in repair_prompt
    assert any("problems" in m["content"] for m in repair_messages[-1:])


async def test_draft_email_still_bad_after_regeneration_is_unchecked():
    bad = {
        "subject": "Upgrade to 9.9.9",
        "body": "You are affected by GHSA-zzzz-yyyy-xxxx on version 2.41.3.",
    }
    bad_again = {
        "subject": "Upgrade to 8.8.8",
        "body": "Please move to version 8.8.8.",
    }
    nexus = FakeNexus({"email": [bad, bad_again]})
    draft = await draft_email(
        make_client(), [make_verdict()], [make_fact()], [make_advisory()], nexus, run_id="run-1"
    )
    assert draft.checked is False
    assert len(nexus.requests) == 2
    assert any("8.8.8" in p for p in draft.problems)
    assert draft.body == bad_again["body"]


async def test_draft_email_regenerates_on_invented_date_and_flags_if_still_bad():
    dated = {
        "subject": "An n8n security update",
        "body": (
            "We will upgrade it to a fixed version on Thursday, 12 June, between 02:00 and "
            "04:00 UTC."
        ),
    }
    nexus = FakeNexus({"email": [dated, GOOD_DRAFT]})
    draft = await draft_email(
        make_client(), [make_verdict()], [make_fact()], [make_advisory()], nexus, run_id="run-1"
    )
    assert draft.checked is True
    assert draft.problems == []
    assert len(nexus.requests) == 2
    repair_prompt = nexus.requests[1]["messages"][-1]["content"]
    assert "Thursday" in repair_prompt
    assert "June" in repair_prompt
    assert "02:00" in repair_prompt

    nexus_bad = FakeNexus({"email": [dated, dated]})
    unchecked = await draft_email(
        make_client(), [make_verdict()], [make_fact()], [make_advisory()], nexus_bad, run_id="run-1"
    )
    assert unchecked.checked is False
    assert any("Thursday" in p for p in unchecked.problems)
    assert len(nexus_bad.requests) == 2
