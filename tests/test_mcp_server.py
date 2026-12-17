"""Tests for the read-only MCP server (tools called directly, offline)."""

import asyncio
from datetime import datetime, timezone

import httpx
import pytest

from rollcall import mcp_server
from rollcall.cli import build_parser
from rollcall.models import (
    Advisory,
    AffectedRange,
    CallRecord,
    EmailDraft,
    Evidence,
    Exposure,
    StackFact,
    Verdict,
)
from rollcall.store import Store

GHSA = "GHSA-hgrm-32rp-xj83"
NOW = datetime(2026, 12, 17, 10, 0, tzinfo=timezone.utc)


def build_store(path):
    store = Store(path)
    store.save_advisory(
        Advisory(
            ghsa_id=GHSA,
            cve_id=None,
            product="n8n",
            severity="high",
            cvss_score=7.5,
            summary="Source Control pull writes files outside the folder",
            description="A logged-in member could overwrite files.",
            published_at=NOW,
            updated_at=NOW,
            url=f"https://github.com/n8n-io/n8n/security/advisories/{GHSA}",
            ranges=[
                AffectedRange(
                    package="n8n",
                    ecosystem="npm",
                    vulnerable_version_range="< 2.41.4",
                    patched_versions=">= 2.41.4",
                )
            ],
        )
    )

    store.save_fact(
        StackFact(
            client_id="c001",
            product="n8n",
            version="2.41.3",
            version_kind="exact",
            hosting="ours",
            host_label="our Hetzner box",
            exposure=Exposure(internet_exposed=True, user_count=3),
            evidence=[
                Evidence(
                    doc_id="2026-11-03_email.txt",
                    quote="We moved Alder Bakery's n8n to 2.41.3 on our Hetzner box.",
                )
            ],
            verified=True,
        )
    )
    store.save_fact(
        StackFact(
            client_id="c002",
            product="n8n",
            version=None,
            version_kind="unknown",
            hosting="ours",
            host_label="n8n-a.harborpine.test",
            evidence=[
                Evidence(
                    doc_id="2026-11-05_notes.txt",
                    quote="Birch Studio's n8n is hosted on n8n-a.harborpine.test.",
                )
            ],
            verified=True,
        )
    )
    store.save_fact(
        StackFact(
            client_id="c003",
            product="n8n",
            version="2.41.5",
            version_kind="exact",
            hosting="client",
            host_label="their own VPS",
            evidence=[
                Evidence(
                    doc_id="2026-11-07_notes.txt",
                    quote="Cedar Works runs n8n 2.41.5 on their own VPS.",
                )
            ],
            verified=True,
        )
    )

    store.save_verdict(
        Verdict(
            client_id="c001",
            product="n8n",
            ghsa_id=GHSA,
            status="AFFECTED",
            exploitability="HIGH",
            version="2.41.3",
            fixed_in="2.41.4",
            reasons=["version 2.41.3 is inside < 2.41.4", "fixed in 2.41.4", "third reason"],
        )
    )
    store.save_verdict(
        Verdict(
            client_id="c002",
            product="n8n",
            ghsa_id=GHSA,
            status="CHECK_VERSION",
            exploitability="UNKNOWN",
            version=None,
            fixed_in=None,
            reasons=["version not recorded in notes"],
        )
    )
    store.save_verdict(
        Verdict(
            client_id="c003",
            product="n8n",
            ghsa_id=GHSA,
            status="NOT_AFFECTED",
            exploitability="UNKNOWN",
            version="2.41.5",
            fixed_in=None,
            reasons=["patched on its release line (backport 2.41.4)"],
        )
    )

    store.save_email(
        EmailDraft(
            client_id="c001",
            subject="A security update for your n8n setup",
            body="Hello, your n8n 2.41.3 is affected by GHSA-hgrm-32rp-xj83.",
            checked=True,
        )
    )
    store.save_call(
        CallRecord(
            call_id="call-1",
            run_id="run-0001",
            purpose="extract",
            client_id="c001",
            served_model="fake",
            latency_ms=12,
            prompt_tokens=100,
            completion_tokens=50,
            cost_usd=0.001,
            status="ok",
            created_at=NOW,
        )
    )
    store.save_run(
        "run-0001",
        {
            "run_id": "run-0001",
            "status_counts": {"AFFECTED": 1, "CHECK_VERSION": 1, "NOT_AFFECTED": 1, "VENDOR_MANAGED": 0},
            "clients_affected": 1,
            "calls": 1,
            "total_cost_usd": 0.001,
            "models_used": {"fake": 1},
            "wall_seconds": 0.5,
            "stale": False,
            "rejected_facts": 0,
            "facts": 3,
            "verdicts": 3,
            "emails": 1,
            "errors": 0,
            "clients_by_status": {"AFFECTED": 1, "CHECK_VERSION": 1, "VENDOR_MANAGED": 0, "NOT_AFFECTED": 1},
            "rollups": [
                {
                    "client_id": "c001",
                    "client_name": "Alder Bakery",
                    "status": "AFFECTED",
                    "products": [
                        {
                            "product": "n8n",
                            "version": "2.41.3",
                            "version_source": "notes",
                            "hosting": "ours",
                            "host_label": "our Hetzner box",
                            "status": "AFFECTED",
                            "exploitability": "HIGH",
                            "affecting_advisories": [GHSA],
                            "fixed_in": "2.41.4",
                            "reasons": ["version 2.41.3 is inside < 2.41.4", "fixed in 2.41.4"],
                        }
                    ],
                },
                {
                    "client_id": "c002",
                    "client_name": "Birch Studio",
                    "status": "CHECK_VERSION",
                    "products": [
                        {
                            "product": "n8n",
                            "version": None,
                            "version_source": None,
                            "hosting": "ours",
                            "host_label": "n8n-a.harborpine.test",
                            "status": "CHECK_VERSION",
                            "exploitability": "UNKNOWN",
                            "affecting_advisories": [],
                            "fixed_in": None,
                            "reasons": ["version not recorded in notes"],
                        }
                    ],
                },
                {
                    "client_id": "c003",
                    "client_name": "Cedar Works",
                    "status": "NOT_AFFECTED",
                    "products": [
                        {
                            "product": "n8n",
                            "version": "2.41.5",
                            "version_source": "notes",
                            "hosting": "client",
                            "host_label": "their own VPS",
                            "status": "NOT_AFFECTED",
                            "exploitability": "UNKNOWN",
                            "affecting_advisories": [],
                            "fixed_in": None,
                            "reasons": ["patched on its release line (backport 2.41.4)"],
                        }
                    ],
                },
            ],
        },
        created_at=NOW.isoformat(),
    )
    return store


@pytest.fixture
def store_path(tmp_path, monkeypatch):
    path = tmp_path / "rollcall.sqlite"
    store = build_store(path)
    store.close()
    monkeypatch.setenv("ROLLCALL_DB", str(path))
    return path


def test_run_summary_latest_and_specific(store_path):
    result = mcp_server.run_summary()
    assert result["run_id"] == "run-0001"
    assert result["when"] == NOW.isoformat()
    assert result["clients_by_status"]["AFFECTED"] == 1
    assert result["advisories"] == 1
    assert result["calls"] == 1
    assert result["cost_usd"] == 0.001
    assert result["models_used"] == {"fake": 1}
    assert result["stale"] is False
    assert mcp_server.run_summary("run-0001")["run_id"] == "run-0001"


def test_run_summary_unknown_run(store_path):
    result = mcp_server.run_summary("nope")
    assert "error" in result
    assert result["available_runs"] == ["run-0001"]


def test_run_summary_missing_database(tmp_path, monkeypatch):
    missing = tmp_path / "missing.sqlite"
    monkeypatch.setenv("ROLLCALL_DB", str(missing))
    result = mcp_server.run_summary()
    assert "error" in result
    assert not missing.exists()


def test_who_is_affected(store_path):
    result = mcp_server.who_is_affected(GHSA)
    assert result["ghsa_id"] == GHSA
    assert result["product"] == "n8n"
    assert [row["client"] for row in result["clients"]] == ["c001", "c002", "c003"]
    first = result["clients"][0]
    assert first["client_name"] == "Alder Bakery"
    assert first["product"] == "n8n"
    assert first["version"] == "2.41.3"
    assert first["status"] == "AFFECTED"
    assert first["exploitability"] == "HIGH"
    assert first["fixed_in"] == "2.41.4"
    assert len(first["reasons"]) == 2
    assert result["clients"][1]["status"] == "CHECK_VERSION"
    assert result["clients"][2]["status"] == "NOT_AFFECTED"


def test_who_is_affected_unknown_advisory(store_path):
    result = mcp_server.who_is_affected("GHSA-0000-0000-0000")
    assert "error" in result


def test_client_status_by_id_and_name(store_path):
    by_id = mcp_server.client_status("c001")
    by_name = mcp_server.client_status("alder")
    by_full = mcp_server.client_status("ALDER BAKERY")
    assert by_id == by_name == by_full

    assert by_id["client_id"] == "c001"
    assert by_id["client_name"] == "Alder Bakery"
    assert by_id["worst_status"] == "AFFECTED"
    assert by_id["worst_exploitability"] == "HIGH"
    assert by_id["sent"] is False
    product = by_id["products"][0]
    assert product["product"] == "n8n"
    assert product["version"] == "2.41.3"
    assert product["hosting"] == "ours"
    assert product["fixed_in"] == "2.41.4"
    assert product["reasons"]
    assert by_id["evidence"] == [
        {
            "product": "n8n",
            "doc_id": "2026-11-03_email.txt",
            "quote": "We moved Alder Bakery's n8n to 2.41.3 on our Hetzner box.",
        }
    ]
    assert by_id["draft"]["subject"] == "A security update for your n8n setup"
    assert "2.41.3" in by_id["draft"]["body"]


def test_client_status_without_draft(store_path):
    result = mcp_server.client_status("c002")
    assert result["worst_status"] == "CHECK_VERSION"
    assert result["draft"] is None
    assert result["sent"] is False


def test_client_status_unknown_and_ambiguous(store_path, tmp_path, monkeypatch):
    assert "error" in mcp_server.client_status("nobody")
    # Two clients whose names both contain "studio"? Only one here, so add a second store.
    path = tmp_path / "other.sqlite"
    store = Store(path)
    store.save_run(
        "r2",
        {
            "run_id": "r2",
            "rollups": [
                {"client_id": "c010", "client_name": "North Studio", "status": "NOT_AFFECTED", "products": []},
                {"client_id": "c011", "client_name": "South Studio", "status": "NOT_AFFECTED", "products": []},
            ],
        },
    )
    store.close()
    monkeypatch.setenv("ROLLCALL_DB", str(path))
    result = mcp_server.client_status("studio")
    assert "error" in result
    assert {item["client_id"] for item in result["matches"]} == {"c010", "c011"}


def test_list_clients(store_path):
    all_clients = mcp_server.list_clients()
    assert all_clients["total"] == 3
    assert [row["client"] for row in all_clients["clients"]] == ["c001", "c002", "c003"]
    assert all_clients["clients"][0]["exploitability"] == "HIGH"

    affected = mcp_server.list_clients(status="AFFECTED")
    assert [row["client"] for row in affected["clients"]] == ["c001"]

    limited = mcp_server.list_clients(limit=1)
    assert len(limited["clients"]) == 1
    assert limited["total"] == 3


def test_tools_never_use_network_clients(store_path, monkeypatch):
    class Boom:
        def __init__(self, *args, **kwargs):
            raise AssertionError("tool tried to create an HTTP client")

    monkeypatch.setattr(httpx, "AsyncClient", Boom)
    monkeypatch.setattr(httpx, "Client", Boom)

    assert mcp_server.run_summary()["run_id"] == "run-0001"
    assert mcp_server.who_is_affected(GHSA)["clients"]
    assert mcp_server.client_status("c001")["sent"] is False
    assert mcp_server.list_clients()["total"] == 3


def test_tool_descriptions_say_read_only_and_never_sent():
    tools = asyncio.run(mcp_server.mcp.list_tools())
    assert {tool.name for tool in tools} == {
        "run_summary",
        "who_is_affected",
        "client_status",
        "list_clients",
    }
    for tool in tools:
        description = (tool.description or "").lower()
        assert "read-only" in description
        assert "never sent" in description


def test_cli_has_mcp_subcommand():
    args = build_parser().parse_args(["mcp"])
    assert args.command == "mcp"
    assert args.func is not None
