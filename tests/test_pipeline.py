"""End-to-end pipeline tests — offline (snapshot advisories, FakeNexus, MockTransport probe)."""

import hashlib
import json

import httpx

from rollcall.catalog import PRODUCTS
from rollcall.pipeline import RunConfig, run
from rollcall.store import Store

GHSA_A = "GHSA-aaaa-bbbb-cccc"
GHSA_B = "GHSA-dddd-eeee-ffff"
GHSA_FLOWISE = "GHSA-ffff-1111-2222"

QUOTE_A = "Exploitation required a logged-in member account."
QUOTE_B = "An unauthenticated attacker could read files."
QUOTE_FLOWISE = "An unauthenticated attacker could trigger this."


def raw_advisory(ghsa_id, summary, description, ranges, severity="high"):
    return {
        "ghsa_id": ghsa_id,
        "cve_id": None,
        "severity": severity,
        "cvss_score": 7.5,
        "summary": summary,
        "description": description,
        "published_at": "2026-12-10T08:00:00Z",
        "updated_at": "2026-12-10T08:00:00Z",
        "html_url": f"https://github.com/example/example/security/advisories/{ghsa_id}",
        "vulnerabilities": [
            {
                "package": {"name": "n8n", "ecosystem": "npm"},
                "vulnerable_version_range": vulnerable,
                "patched_versions": patched,
            }
            for vulnerable, patched in ranges
        ],
    }


def write_snapshot(root):
    snapshot = root / "snapshot"
    snapshot.mkdir()
    n8n = [
        raw_advisory(
            GHSA_A,
            "Source Control pull writes files outside the folder",
            "## Impact\n\nA user who could push commits could overwrite files. "
            f"{QUOTE_A}\n\n## Patches\n\nFixed in 2.41.4 and 2.42.1.",
            [("< 2.42.1", ">= 2.42.1"), ("< 2.41.4", ">= 2.41.4")],
        ),
        raw_advisory(
            GHSA_B,
            "Local file read in the export endpoint",
            f"## Impact\n\n{QUOTE_B}\n\n## Patches\n\nFixed in 2.49.0.",
            [("< 2.49.0", ">= 2.49.0")],
        ),
    ]
    (snapshot / "n8n.json").write_text(json.dumps(n8n), encoding="utf-8")
    flowise = [
        raw_advisory(
            GHSA_FLOWISE,
            "Flowise issue nobody runs",
            f"## Impact\n\n{QUOTE_FLOWISE}",
            [("< 9.9.9", ">= 9.9.9")],
        )
    ]
    (snapshot / "flowise.json").write_text(json.dumps(flowise), encoding="utf-8")
    return snapshot


def write_client(root, client_id, slug, name, docs):
    folder = root / f"{client_id}_{slug}"
    folder.mkdir(parents=True)
    for filename, text in docs.items():
        (folder / filename).write_text(text, encoding="utf-8")
    return {"name": name}


def write_agency(root):
    agency = root / "agency"
    agency.mkdir()
    truth = {}
    truth["c101"] = write_client(
        agency,
        "c101",
        "alder_bakery",
        "Alder Bakery",
        {
            "2026-11-03_email.txt": (
                "We moved Alder Bakery's n8n to 2.41.3 on our Hetzner box. "
                "It has a public webhook URL and 3 people edit workflows.\n"
            )
        },
    )
    truth["c102"] = write_client(
        agency,
        "c102",
        "birch_studio",
        "Birch Studio",
        {
            "2026-11-05_notes.txt": (
                "Birch Studio's n8n is hosted on n8n-a.harborpine.test. "
                "We did not note which version it runs.\n"
            )
        },
    )
    truth["c103"] = write_client(
        agency,
        "c103",
        "cedar_works",
        "Cedar Works",
        {"2026-11-06_notes.txt": "Cedar Works runs n8n somewhere.\n"},
    )
    (agency / "ground_truth.json").write_text(json.dumps(truth), encoding="utf-8")
    return agency


EXTRACT_BY_CLIENT = {
    "c101": {
        "facts": [
            {
                "product": "n8n",
                "version": "2.41.3",
                "version_kind": "exact",
                "hosting": "ours",
                "host_label": "our Hetzner box",
                "exposure": {
                    "internet_exposed": True,
                    "user_count": 3,
                    "owner_setup_pending": None,
                },
                "evidence": [
                    {
                        "doc_id": "2026-11-03_email.txt",
                        "quote": "We moved Alder Bakery's n8n to 2.41.3 on our Hetzner box.",
                    }
                ],
            }
        ]
    },
    "c102": {
        "facts": [
            {
                "product": "n8n",
                "version": None,
                "version_kind": "unknown",
                "hosting": "ours",
                "host_label": "n8n-a.harborpine.test",
                "exposure": {
                    "internet_exposed": True,
                    "user_count": None,
                    "owner_setup_pending": None,
                },
                "evidence": [
                    {
                        "doc_id": "2026-11-05_notes.txt",
                        "quote": "Birch Studio's n8n is hosted on n8n-a.harborpine.test.",
                    }
                ],
            }
        ]
    },
}

CONDITIONS_BY_GHSA = {
    GHSA_A: {
        "requires_login": "yes",
        "min_role": "member",
        "requires_feature": None,
        "one_liner": "A logged-in member could overwrite files outside the Source Control folder.",
        "quote": QUOTE_A,
    },
    GHSA_B: {
        "requires_login": "no",
        "min_role": "none",
        "requires_feature": None,
        "one_liner": "Anyone who can reach the server could read files.",
        "quote": QUOTE_B,
    },
}

EMAIL_DRAFT = {
    "subject": "A security update for your n8n setup",
    "body": (
        "Hello,\n\n"
        "The n8n team published security advisories (GHSA-aaaa-bbbb-cccc and "
        "GHSA-dddd-eeee-ffff) for issues in n8n. Your instance runs version 2.41.3, which is "
        "affected. The fixed version for one issue is 2.41.4.\n\n"
        "We will schedule the update this week and confirm when it is done.\n\n"
        "— Harbor & Pine Automation"
    ),
}


def fake_handler(messages, purpose, client_id=None, ghsa_id=None):
    if purpose == "extract":
        if client_id == "c103":
            raise RuntimeError("nexus exploded for c103")
        return EXTRACT_BY_CLIENT[client_id]
    if purpose == "conditions":
        return CONDITIONS_BY_GHSA[ghsa_id]
    if purpose == "email":
        return EMAIL_DRAFT
    raise AssertionError(f"unexpected purpose {purpose!r}")


def probe_transport(seen: list[str]):
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(f"{request.method} {request.url.path}")
        if request.url.path == "/rest/settings":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "userManagement": {"showSetupOnFirstLoad": True},
                        "versionCli": "2.41.3",
                    }
                },
            )
        if request.url.path == "/metrics":
            return httpx.Response(
                200,
                text='n8n_version_info{version="v2.41.3",major="2",minor="41",patch="3"} 1\n',
            )
        return httpx.Response(404)

    return httpx.MockTransport(handler)


def test_run_config_defaults():
    cfg = RunConfig()
    assert set(cfg.products) == set(PRODUCTS.keys())
    assert cfg.since.isoformat() == "2026-11-01"
    assert cfg.advisories_mode == "snapshot"
    assert cfg.concurrency == 8
    assert cfg.nexus is None and cfg.store is None and cfg.run_id is None


async def test_pipeline_end_to_end(tmp_path):
    from rollcall.nexus import FakeNexus

    agency = write_agency(tmp_path)
    snapshot = write_snapshot(tmp_path)
    allowlist = tmp_path / "probe-targets.json"
    allowlist.write_text(
        json.dumps({"n8n-a.harborpine.test": {"url": "http://127.0.0.1:5671"}}),
        encoding="utf-8",
    )

    events: list[dict] = []
    nexus = FakeNexus(fake_handler)
    store = Store(":memory:")
    probe_seen: list[str] = []
    async with httpx.AsyncClient(transport=probe_transport(probe_seen)) as probe_client:
        cfg = RunConfig(
            agency_dir=agency,
            products=["n8n", "flowise"],
            since=None,
            advisories_mode="snapshot",
            snapshot_dir=snapshot,
            allowlist_path=allowlist,
            concurrency=4,
            nexus=nexus,
            store=store,
            run_id="run-test-1",
            probe_client=probe_client,
        )
        summary = await run(cfg, events.append)

    types = [event["type"] for event in events]

    # --- event order: agency first; advisories and facts may interleave, both before conditions;
    #     conditions < verdicts < probe < emails < done ---
    assert types[0] == "agency"
    assert types[-1] == "done"
    advisories_index = types.index("advisories")
    # Advisories and extraction run concurrently: either may come first, but both finish
    # before conditions are read.
    assert advisories_index < types.index("condition")
    assert max(i for i, t in enumerate(types) if t == "fact") < types.index("condition")
    assert max(i for i, t in enumerate(types) if t == "condition") < types.index("verdict")
    assert types.index("probe") < max(i for i, t in enumerate(types) if t == "verdict")
    assert max(i for i, t in enumerate(types) if t == "verdict") < types.index("email")
    assert max(i for i, t in enumerate(types) if t == "email") < types.index("done")

    # --- agency event: ids, names and doc ids ---
    agency_event = events[0]
    assert [c["client_id"] for c in agency_event["clients"]] == ["c101", "c102", "c103"]
    assert [c["name"] for c in agency_event["clients"]] == [
        "Alder Bakery",
        "Birch Studio",
        "Cedar Works",
    ]
    assert agency_event["clients"][0]["docs"] == ["2026-11-03_email.txt"]
    assert agency_event["clients"][1]["docs"] == ["2026-11-05_notes.txt"]

    # --- advisories event ---
    advisories_event = next(e for e in events if e["type"] == "advisories")
    assert advisories_event["count"] == 3  # two n8n + one flowise
    assert advisories_event["stale"] is False
    assert advisories_event["source"]["n8n"] == "snapshot"
    assert advisories_event["source"]["flowise"] == "snapshot"

    # --- facts incl. rejected: 2 verified facts; c103 failed with an error event ---
    fact_events = [e for e in events if e["type"] == "fact"]
    assert len(fact_events) == 2
    assert all(e["fact"]["verified"] for e in fact_events)
    error_events = [e for e in events if e["type"] == "error"]
    assert len(error_events) == 1
    assert error_events[0]["where"] == "extract:c103"
    assert "nexus exploded" in error_events[0]["message"]

    # --- conditions only for products with verified facts (no flowise advisory) ---
    condition_events = [e for e in events if e["type"] == "condition"]
    assert sorted(e["ghsa_id"] for e in condition_events) == sorted([GHSA_A, GHSA_B])

    # --- probe ran once for the allow-listed host only ---
    probe_events = [e for e in events if e["type"] == "probe"]
    assert len(probe_events) == 1
    assert probe_events[0]["host"] == "n8n-a.harborpine.test"
    assert probe_events[0]["probe"]["version"] == "2.41.3"
    assert probe_events[0]["probe"]["method"] == "metrics"
    assert probe_events[0]["probe"]["owner_setup_pending"] is True
    assert probe_seen == ["GET /rest/settings", "GET /metrics"]

    # --- verdicts: c101 has 2 AFFECTED; c102 starts CHECK_VERSION then probe -> AFFECTED ---
    verdict_events = [e for e in events if e["type"] == "verdict"]
    assert len(verdict_events) == 6  # 4 initial + 2 updated after probe
    c102_initial = [
        e["verdict"]
        for e in verdict_events
        if e["verdict"]["client_id"] == "c102" and e["verdict"]["status"] == "CHECK_VERSION"
    ]
    assert len(c102_initial) == 2
    c102_updated = [
        e["verdict"]
        for e in verdict_events
        if e["verdict"]["client_id"] == "c102" and e["verdict"]["status"] == "AFFECTED"
    ]
    assert len(c102_updated) == 2
    for verdict in c102_updated:
        assert verdict["version"] == "2.41.3"
        assert verdict["probe"] is not None
        assert any("live probe via metrics" in r for r in verdict["reasons"])
    # owner_setup_pending from the probe makes exploitability HIGH for c102
    assert all(v["exploitability"] == "HIGH" for v in c102_updated)

    # c101: GHSA-A is medium + logged-in member + 3 users -> MEDIUM; GHSA-B no login -> HIGH
    c101_verdicts = {
        e["verdict"]["ghsa_id"]: e["verdict"]
        for e in verdict_events
        if e["verdict"]["client_id"] == "c101"
    }
    assert c101_verdicts[GHSA_A]["status"] == "AFFECTED"
    assert c101_verdicts[GHSA_A]["fixed_in"] == "2.41.4"
    assert c101_verdicts[GHSA_A]["exploitability"] == "MEDIUM"
    assert c101_verdicts[GHSA_B]["status"] == "AFFECTED"
    assert c101_verdicts[GHSA_B]["fixed_in"] == "2.49.0"
    assert c101_verdicts[GHSA_B]["exploitability"] == "HIGH"

    # --- emails for the two clients with actionable verdicts ---
    email_events = [e for e in events if e["type"] == "email"]
    assert sorted(e["client_id"] for e in email_events) == ["c101", "c102"]
    assert all(e["email"]["checked"] for e in email_events)

    # --- calls: 4 extract (c103 failed twice: one retry) + 2 conditions + 2 emails = 8 ---
    call_events = [e for e in events if e["type"] == "call"]
    assert len(call_events) == 8
    assert summary.calls == 8
    assert summary.models_used == {"fake": 8}
    assert summary.total_cost_usd == 0.0
    assert summary.stale is False
    assert summary.rejected_facts == 0
    assert summary.clients_affected == 2
    assert summary.status_counts == {
        "AFFECTED": 4,
        "CHECK_VERSION": 0,
        "NOT_AFFECTED": 0,
        "VENDOR_MANAGED": 0,
    }
    assert summary.errors == 1
    assert summary.wall_seconds >= 0
    assert summary.run_id == "run-test-1"

    # --- rollups: provisional per client during extraction, then finals, then probed client again ---
    rollup_events = [e for e in events if e["type"] == "rollup"]
    provisional = [e for e in rollup_events if e.get("provisional") is True]
    finals = [e for e in rollup_events if e.get("provisional") is False]
    assert all(e.get("provisional") in (True, False) for e in rollup_events)
    # c101 and c102 extracted successfully; c103 failed so it gets no provisional rollup.
    assert sorted(e["client"]["client_id"] for e in provisional) == ["c101", "c102"]
    assert len(finals) == 4
    assert len(rollup_events) == 6
    last_provisional = max(i for i, e in enumerate(events) if e["type"] == "rollup" and e.get("provisional") is True)
    first_final = min(i for i, e in enumerate(events) if e["type"] == "rollup" and e.get("provisional") is False)
    assert last_provisional < first_final
    # Provisional rollups arrive as soon as extraction finishes, before conditions are read.
    assert last_provisional < types.index("condition")
    # A provisional rollup waits for both the client's facts and the advisories.
    for i, event in enumerate(events):
        if event["type"] == "rollup" and event.get("provisional") is True:
            client_id = event["client"]["client_id"]
            assert i > advisories_index
            assert i > max(
                j
                for j, fact_event in enumerate(events)
                if fact_event["type"] == "fact" and fact_event["client_id"] == client_id
            )
    first_rollup_index = first_final
    assert max(i for i, t in enumerate(types) if t == "verdict" and i < types.index("probe")) < first_rollup_index
    assert first_rollup_index < types.index("probe")
    assert max(i for i, t in enumerate(types) if t == "verdict") < max(
        i for i, t in enumerate(types) if t == "rollup"
    ) < types.index("email")
    assert sorted(e["client"]["client_id"] for e in finals[:3]) == ["c101", "c102", "c103"]
    # Provisional c101: status is already final (AFFECTED) but exploitability waits for conditions.
    c101_provisional = next(
        e["client"] for e in provisional if e["client"]["client_id"] == "c101"
    )
    assert c101_provisional["status"] == "AFFECTED"
    assert c101_provisional["products"][0]["exploitability"] == "UNKNOWN"
    c102_rollup = [e["client"] for e in rollup_events if e["client"]["client_id"] == "c102"][-1]
    assert c102_rollup["status"] == "AFFECTED"
    product = c102_rollup["products"][0]
    assert product["version"] == "2.41.3"
    assert product["version_source"] == "live probe"
    assert product["exploitability"] == "HIGH"
    assert product["fixed_in"] == "2.49.0"
    assert summary.clients_by_status == {
        "AFFECTED": 2,
        "CHECK_VERSION": 0,
        "NOT_AFFECTED": 1,
        "VENDOR_MANAGED": 0,
    }
    assert {r.client_id for r in summary.rollups} == {"c101", "c102", "c103"}
    assert isinstance(events[-1]["summary"]["rollups"][0], dict)

    # --- Nexus metadata: opaque end-user id per client, session id = run id ---
    extract_requests = [r for r in nexus.requests if r["purpose"] == "extract"]
    assert {r["client_id"] for r in extract_requests} == {"c101", "c102", "c103"}
    for request in extract_requests:
        expected = "client-" + hashlib.sha256(request["client_id"].encode()).hexdigest()[:10]
        assert request["end_user_id"] == expected
        assert request["session_id"] == "run-test-1"
    assert all(r["session_id"] == "run-test-1" for r in nexus.requests)

    # --- everything persisted ---
    assert len(store.list_advisories()) == 3
    assert len(store.list_conditions()) == 2
    assert len(store.list_facts()) == 3  # 2 initial + c102 updated after probe
    assert len(store.list_verdicts()) == 6
    assert len(store.list_emails()) == 2
    assert len(store.list_calls()) == 8
    runs = store.list_runs()
    assert len(runs) == 1
    assert runs[0]["run_id"] == "run-test-1"
    assert runs[0]["status_counts"]["AFFECTED"] == 4
    store.close()


async def test_pipeline_counts_rejected_facts_and_skips_conditions(tmp_path):
    from rollcall.nexus import FakeNexus

    agency = tmp_path / "agency"
    agency.mkdir()
    write_client(
        agency,
        "c201",
        "dune_cafe",
        "Dune Cafe",
        {"2026-11-08_notes.txt": "Nothing about servers was written down.\n"},
    )
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    (snapshot / "n8n.json").write_text(
        json.dumps(
            [
                raw_advisory(
                    GHSA_A,
                    "Source Control pull writes files outside the folder",
                    f"## Impact\n\n{QUOTE_A}",
                    [("< 2.42.1", ">= 2.42.1")],
                )
            ]
        ),
        encoding="utf-8",
    )

    def handler(messages, purpose, client_id=None, ghsa_id=None):
        assert purpose == "extract"
        return {
            "facts": [
                {
                    "product": "n8n",
                    "version": "2.41.3",
                    "version_kind": "exact",
                    "hosting": "ours",
                    "host_label": None,
                    "exposure": {},
                    "evidence": [
                        {"doc_id": "2026-11-08_notes.txt", "quote": "We run n8n 2.41.3"}
                    ],
                }
            ]
        }

    events: list[dict] = []
    nexus = FakeNexus(handler)
    store = Store(":memory:")
    cfg = RunConfig(
        agency_dir=agency,
        products=["n8n"],
        since=None,
        snapshot_dir=snapshot,
        nexus=nexus,
        store=store,
        run_id="run-rejected",
    )
    summary = await run(cfg, events.append)

    fact_events = [e for e in events if e["type"] == "fact"]
    assert len(fact_events) == 1
    assert fact_events[0]["fact"]["verified"] is False
    assert fact_events[0]["fact"]["rejected_reason"] == "product not in evidence"
    assert summary.rejected_facts == 1
    assert summary.status_counts == {
        "AFFECTED": 0,
        "CHECK_VERSION": 0,
        "NOT_AFFECTED": 0,
        "VENDOR_MANAGED": 0,
    }
    assert not [e for e in events if e["type"] in ("condition", "verdict", "email", "probe")]
    assert len(nexus.requests) == 1  # extract only
    assert events[-1]["type"] == "done"
    store.close()


async def test_pipeline_retries_extraction_and_conditions_once(tmp_path):
    from rollcall.nexus import FakeNexus

    agency = tmp_path / "agency"
    agency.mkdir()
    write_client(
        agency,
        "c301",
        "fern_deli",
        "Fern Deli",
        {"2026-11-09_notes.txt": "Fern Deli runs n8n 2.41.3 on our box.\n"},
    )
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    (snapshot / "n8n.json").write_text(
        json.dumps(
            [
                raw_advisory(
                    GHSA_A,
                    "Source Control pull writes files outside the folder",
                    f"## Impact\n\n{QUOTE_A}",
                    [("< 2.42.1", ">= 2.42.1")],
                )
            ]
        ),
        encoding="utf-8",
    )

    attempts = {"extract": 0, "conditions": 0}

    def handler(messages, purpose, client_id=None, ghsa_id=None):
        if purpose == "extract":
            attempts["extract"] += 1
            if attempts["extract"] == 1:
                raise RuntimeError("transient extract failure")
            return {
                "facts": [
                    {
                        "product": "n8n",
                        "version": "2.41.3",
                        "version_kind": "exact",
                        "hosting": "ours",
                        "host_label": None,
                        "exposure": {},
                        "evidence": [
                            {"doc_id": "2026-11-09_notes.txt", "quote": "Fern Deli runs n8n 2.41.3 on our box."}
                        ],
                    }
                ]
            }
        if purpose == "conditions":
            attempts["conditions"] += 1
            if attempts["conditions"] == 1:
                raise RuntimeError("transient conditions failure")
            return CONDITIONS_BY_GHSA[GHSA_A]
        if purpose == "email":
            return EMAIL_DRAFT
        raise AssertionError(purpose)

    events: list[dict] = []
    nexus = FakeNexus(handler)
    store = Store(":memory:")
    cfg = RunConfig(
        agency_dir=agency,
        products=["n8n"],
        since=None,
        snapshot_dir=snapshot,
        nexus=nexus,
        store=store,
        run_id="run-retry",
    )
    summary = await run(cfg, events.append)

    assert attempts == {"extract": 2, "conditions": 2}
    assert not [e for e in events if e["type"] == "error"]
    assert len([e for e in events if e["type"] == "fact"]) == 1
    assert len([e for e in events if e["type"] == "condition"]) == 1
    assert summary.errors == 0
    assert summary.status_counts["AFFECTED"] == 1
    store.close()


async def test_pipeline_emits_facts_before_slow_advisories(tmp_path, monkeypatch):
    """Extraction starts right after the agency event; slow advisories arrive after the facts."""
    import asyncio

    import rollcall.pipeline as pipeline_module
    from rollcall.nexus import FakeNexus

    agency = write_agency(tmp_path)
    snapshot = write_snapshot(tmp_path)
    allowlist = tmp_path / "probe-targets.json"
    allowlist.write_text(json.dumps({}), encoding="utf-8")

    real_get_advisories_async = pipeline_module.get_advisories_async

    async def slow_advisories(*args, **kwargs):
        await asyncio.sleep(0.1)
        return await real_get_advisories_async(*args, **kwargs)

    monkeypatch.setattr(pipeline_module, "get_advisories_async", slow_advisories)

    events: list[dict] = []
    nexus = FakeNexus(fake_handler)
    store = Store(":memory:")
    cfg = RunConfig(
        agency_dir=agency,
        products=["n8n", "flowise"],
        since=None,
        advisories_mode="snapshot",
        snapshot_dir=snapshot,
        allowlist_path=allowlist,
        concurrency=4,
        nexus=nexus,
        store=store,
        run_id="run-slow-advisories",
    )
    summary = await run(cfg, events.append)

    types = [event["type"] for event in events]
    advisories_index = types.index("advisories")
    fact_indices = [i for i, t in enumerate(types) if t == "fact"]

    assert types[0] == "agency"
    assert len(fact_indices) == 2
    # Facts are emitted while the advisory fetch is still in flight.
    assert max(fact_indices) < advisories_index
    assert types.index("condition") > advisories_index

    provisional = [
        (i, event)
        for i, event in enumerate(events)
        if event["type"] == "rollup" and event.get("provisional") is True
    ]
    assert sorted(event["client"]["client_id"] for _, event in provisional) == ["c101", "c102"]
    # Provisional rollups for clients that finished before advisories arrive right after them.
    assert all(i > advisories_index for i, _ in provisional)
    assert all(i < types.index("condition") for i, _ in provisional)
    c101_provisional = next(
        event["client"] for _, event in provisional if event["client"]["client_id"] == "c101"
    )
    assert c101_provisional["status"] == "AFFECTED"
    assert c101_provisional["products"][0]["exploitability"] == "UNKNOWN"

    # Final counts are unchanged by the concurrency change (no allow-listed host to probe).
    assert summary.facts == 2
    assert summary.status_counts == {
        "AFFECTED": 2,
        "CHECK_VERSION": 2,
        "NOT_AFFECTED": 0,
        "VENDOR_MANAGED": 0,
    }
    assert summary.clients_by_status == {
        "AFFECTED": 1,
        "CHECK_VERSION": 1,
        "NOT_AFFECTED": 1,
        "VENDOR_MANAGED": 0,
    }
    assert summary.emails == 2
    assert summary.errors == 1
    assert events[-1]["type"] == "done"
    assert {r.client_id for r in summary.rollups} == {"c101", "c102", "c103"}
    store.close()
