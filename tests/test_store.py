"""Round-trip every model through the SQLite store."""

from datetime import date, datetime, timezone

from rollcall.models import (
    Advisory,
    AffectedRange,
    CallRecord,
    Conditions,
    EmailDraft,
    Evidence,
    Exposure,
    StackFact,
    Verdict,
)
from rollcall.store import Store

NOW = datetime(2026, 12, 17, 12, 0, 0, tzinfo=timezone.utc)


def make_fact(client_id="c017", product="n8n", version="2.41.5") -> StackFact:
    return StackFact(
        client_id=client_id,
        product=product,
        version=version,
        version_kind="exact",
        hosting="ours",
        host_label="our Hetzner box",
        exposure=Exposure(internet_exposed=False, user_count=2, owner_setup_pending=True),
        evidence=[Evidence(doc_id="2026-11-03_email.txt", quote="bumped their n8n to 2.41.5 on Tuesday")],
        verified=True,
    )


def make_advisory(ghsa_id="GHSA-2hp6-wg77-qcr7") -> Advisory:
    return Advisory(
        ghsa_id=ghsa_id,
        cve_id="CVE-2026-154448",
        product="n8n",
        severity="medium",
        cvss_score=None,
        summary="A test advisory",
        description="A longer description.",
        published_at=NOW,
        updated_at=NOW,
        url=f"https://github.com/n8n-io/n8n/security/advisories/{ghsa_id}",
        ranges=[
            AffectedRange(package="n8n", ecosystem="npm", vulnerable_version_range="< 2.42.1", patched_versions=">= 2.42.1")
        ],
    )


def make_conditions(ghsa_id="GHSA-2hp6-wg77-qcr7") -> Conditions:
    return Conditions(
        ghsa_id=ghsa_id,
        requires_login="no",
        min_role="none",
        requires_feature=None,
        one_liner="Unauthenticated endpoint reachable on any install.",
        quote="The OAuth credential callback endpoint, which did not require authentication.",
        verified=True,
        served_model="fake",
    )


def make_verdict() -> Verdict:
    return Verdict(
        client_id="c017",
        product="n8n",
        ghsa_id="GHSA-2hp6-wg77-qcr7",
        status="AFFECTED",
        exploitability="HIGH",
        version="2.41.3",
        fixed_in="2.41.4",
        reasons=["instance is on 2.41.3", "owner setup never finished"],
        probe=None,
    )


def make_call() -> CallRecord:
    return CallRecord(
        call_id="call-0001",
        run_id="run-0001",
        purpose="extract",
        client_id="c017",
        ghsa_id=None,
        served_model="fake",
        latency_ms=1234,
        prompt_tokens=100,
        completion_tokens=50,
        cost_usd=0.001,
        attempts=1,
        status="ok",
        created_at=NOW,
    )


def make_email() -> EmailDraft:
    return EmailDraft(
        client_id="c017",
        subject="Action needed: n8n security update",
        body="We will update your n8n from 2.41.3 to 2.41.4 on Friday.",
        checked=True,
        problems=[],
        served_model="fake",
    )


def test_roundtrip_all_models(tmp_path):
    with Store(tmp_path / "rollcall.db") as store:
        store.save_run("run-0001", {"since": "2026-11-01", "mode": "snapshot", "created": date(2026, 12, 17).isoformat()})
        store.save_run("run-0002", {"since": None, "mode": "live"})

        fact = make_fact()
        store.save_fact(fact)

        advisory = make_advisory()
        store.save_advisory(advisory)

        conditions = make_conditions()
        store.save_conditions(conditions, advisory_updated_at=advisory.updated_at.isoformat())

        verdict = make_verdict()
        store.save_verdict(verdict)

        call = make_call()
        store.save_call(call)

        email = make_email()
        store.save_email(email)

        assert store.list_runs() == [
            {"since": "2026-11-01", "mode": "snapshot", "created": "2026-12-17"},
            {"since": None, "mode": "live"},
        ]
        assert store.list_facts() == [fact]
        assert store.list_advisories() == [advisory]
        assert store.list_conditions() == [conditions]
        assert store.list_verdicts() == [verdict]
        assert store.list_calls() == [call]
        assert store.list_emails() == [email]


def test_advisory_upsert_by_ghsa_id(tmp_path):
    store = Store(tmp_path / "rollcall.db")
    try:
        store.save_advisory(make_advisory())
        updated = make_advisory()
        updated = updated.model_copy(update={"summary": "Updated summary"})
        store.save_advisory(updated)
        assert store.list_advisories() == [updated]
        assert store.get_advisory("GHSA-2hp6-wg77-qcr7") == updated
        assert store.get_advisory("GHSA-nope") is None
    finally:
        store.close()


def test_conditions_cache_invalidation(tmp_path):
    store = Store(tmp_path / "rollcall.db")
    try:
        conditions = make_conditions()
        store.save_conditions(conditions, advisory_updated_at="2026-12-10T08:53:09+00:00")
        assert store.get_conditions("GHSA-2hp6-wg77-qcr7") == conditions
        assert store.get_conditions("GHSA-2hp6-wg77-qcr7", "2026-12-10T08:53:09+00:00") == conditions
        # advisory updated since the conditions were read → cache miss
        assert store.get_conditions("GHSA-2hp6-wg77-qcr7", "2026-12-11T00:00:00+00:00") is None
        assert store.get_conditions("GHSA-other") is None
    finally:
        store.close()


def test_filters(tmp_path):
    store = Store(tmp_path / "rollcall.db")
    try:
        store.save_fact(make_fact(client_id="c001", product="n8n"))
        store.save_fact(make_fact(client_id="c001", product="flowise", version=None))
        store.save_fact(make_fact(client_id="c002", product="n8n", version="1.123.90"))

        assert len(store.list_facts()) == 3
        assert [f.product for f in store.list_facts(client_id="c001")] == ["n8n", "flowise"]
        assert [f.client_id for f in store.list_facts(product="n8n")] == ["c001", "c002"]

        store.save_verdict(make_verdict())
        verdict2 = make_verdict().model_copy(update={"product": "flowise"})
        store.save_verdict(verdict2)
        assert len(store.list_verdicts()) == 2
        assert store.list_verdicts(product="n8n") == [make_verdict()]

        store.save_call(make_call())
        store.save_call(make_call().model_copy(update={"call_id": "call-0002", "purpose": "email"}))
        assert len(store.list_calls()) == 2
        assert [c.call_id for c in store.list_calls(purpose="extract")] == ["call-0001"]

        store.save_email(make_email())
        assert store.list_emails(client_id="c017") == [make_email()]
        assert store.list_emails(client_id="c999") == []
    finally:
        store.close()


def test_persistence_across_reopen(tmp_path):
    db = tmp_path / "rollcall.db"
    with Store(db) as store:
        store.save_advisory(make_advisory())
    with Store(db) as store:
        assert store.list_advisories() == [make_advisory()]
