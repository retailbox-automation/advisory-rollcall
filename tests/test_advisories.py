"""Advisories tests — offline only (snapshot files and httpx.MockTransport)."""

import asyncio
import json
import time
from datetime import date
from pathlib import Path

import httpx

from rollcall.advisories import (
    fetch_product,
    fetch_product_async,
    get_advisories,
    get_advisories_async,
    load_snapshot,
)
from rollcall.catalog import PRODUCTS
from rollcall.models import Advisory
from rollcall.versions import check

SNAPSHOT_DIR = Path(__file__).resolve().parent.parent / "data" / "advisories-snapshot"


# --- snapshot loading -----------------------------------------------------------


def test_snapshot_loads_all_six_products():
    assert len(PRODUCTS) == 6
    for key in PRODUCTS:
        advisories = load_snapshot(key, dir=str(SNAPSHOT_DIR))
        assert advisories, f"snapshot for {key} is empty"
        assert all(isinstance(a, Advisory) for a in advisories)
        assert all(a.product == key for a in advisories)
        assert all(a.ranges for a in advisories)
        assert all(a.url.startswith("https://") for a in advisories)
        assert all(a.severity in ("low", "medium", "high", "critical", "unknown") for a in advisories)


def test_snapshot_n8n_ghsa_2hp6_backport_check():
    advisories = load_snapshot("n8n", dir=str(SNAPSHOT_DIR))
    adv = next(a for a in advisories if a.ghsa_id == "GHSA-2hp6-wg77-qcr7")
    assert adv.product == "n8n"
    assert adv.severity == "medium"

    patched = check("2.41.5", adv.ranges)
    assert patched.vulnerable is False
    assert "backport 2.41.4" in patched.rule

    affected = check("2.41.3", adv.ranges)
    assert affected.vulnerable is True
    assert affected.fixed_in == "2.41.4"


# --- live fetch with MockTransport ---------------------------------------------

LIVE_ITEMS = [
    {
        "ghsa_id": "GHSA-test-0001-aaaa",
        "cve_id": "CVE-2026-0001",
        "severity": "moderate",
        "summary": "Test advisory",
        "description": "A test description.",
        "published_at": "2026-12-11T00:00:00Z",
        "updated_at": "2026-12-11T00:00:00Z",
        "html_url": "https://github.com/n8n-io/n8n/security/advisories/GHSA-test-0001-aaaa",
        "vulnerabilities": [
            {
                "package": {"ecosystem": "npm", "name": "n8n"},
                "vulnerable_version_range": "< 2.50.9",
                "patched_versions": ">= 2.50.9",
            },
            {
                "package": {"ecosystem": "docker", "name": "n8nio/n8n"},
                "vulnerable_version_range": "< 2.50.9",
                "patched_versions": ">= 2.50.9",
            },
        ],
        "cvss_score": 6.5,
    },
    {
        "ghsa_id": "GHSA-with-drawn-0001",
        "cve_id": None,
        "severity": "high",
        "summary": "Withdrawn advisory",
        "description": "Should be skipped.",
        "published_at": "2026-12-09T00:00:00Z",
        "updated_at": "2026-12-09T00:00:00Z",
        "withdrawn_at": "2026-12-10T00:00:00Z",
        "html_url": "https://github.com/n8n-io/n8n/security/advisories/GHSA-with-drawn-0001",
        "vulnerabilities": [],
        "cvss_score": None,
    },
    {
        "ghsa_id": "GHSA-test-0002-bbbb",
        "cve_id": None,
        "summary": "No severity field",
        "description": "Severity missing.",
        "published_at": "2026-12-10T00:00:00Z",
        "updated_at": "2026-12-10T00:00:00Z",
        "html_url": "https://github.com/n8n-io/n8n/security/advisories/GHSA-test-0002-bbbb",
        "vulnerabilities": [
            {
                "package": {"ecosystem": "npm", "name": "n8n"},
                "vulnerable_version_range": "< 2.38.0",
                "patched_versions": ">= 2.38.0",
            }
        ],
        "cvss_score": None,
    },
]


def _ok_handler(request: httpx.Request) -> httpx.Response:
    assert request.url.host == "api.github.com"
    assert request.url.path == "/repos/n8n-io/n8n/security-advisories"
    assert request.url.params["state"] == "published"
    assert request.url.params["per_page"] == "100"
    assert request.headers["accept"] == "application/vnd.github+json"
    assert request.headers["x-github-api-version"] == "2022-11-28"
    return httpx.Response(200, json=LIVE_ITEMS)


def test_live_fetch_maps_fields():
    with httpx.Client(transport=httpx.MockTransport(_ok_handler)) as client:
        advisories = fetch_product("n8n", client=client)

    assert [a.ghsa_id for a in advisories] == ["GHSA-test-0001-aaaa", "GHSA-test-0002-bbbb"]
    first = advisories[0]
    assert first.product == "n8n"
    assert first.severity == "medium"  # GitHub "moderate" → our "medium"
    assert first.cve_id == "CVE-2026-0001"
    assert first.cvss_score == 6.5
    assert first.url.endswith("GHSA-test-0001-aaaa")
    assert len(first.ranges) == 2  # every package is kept
    assert first.ranges[0].package == "n8n"
    assert first.ranges[1].ecosystem == "docker"
    assert advisories[1].severity == "unknown"  # missing severity → unknown


def test_live_fetch_sends_token_when_given():
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.update(dict(request.headers))
        return httpx.Response(200, json=[])

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        fetch_product("n8n", token="test-token-not-real", client=client)
    assert seen["authorization"] == "Bearer test-token-not-real"


# --- get_advisories: modes, cache, stale fallback ---------------------------------


def test_get_advisories_snapshot_mode():
    result = get_advisories(["n8n", "flowise"], since=None, mode="snapshot", cache_dir="unused", snapshot_dir=SNAPSHOT_DIR)
    assert result.stale is False
    assert result.errors == []
    assert result.sources == {"n8n": "snapshot", "flowise": "snapshot"}
    assert {a.product for a in result.advisories} == {"n8n", "flowise"}


def test_get_advisories_since_filter():
    result = get_advisories(["n8n"], since=date(2026, 12, 1), mode="snapshot", cache_dir="unused", snapshot_dir=SNAPSHOT_DIR)
    assert result.advisories
    assert all(a.published_at.date() >= date(2026, 12, 1) for a in result.advisories)
    assert len(result.advisories) < len(load_snapshot("n8n", dir=str(SNAPSHOT_DIR)))

    future = get_advisories(["n8n"], since=date(2027, 1, 1), mode="snapshot", cache_dir="unused", snapshot_dir=SNAPSHOT_DIR)
    assert future.advisories == []


def test_get_advisories_live_writes_cache(tmp_path):
    with httpx.Client(transport=httpx.MockTransport(_ok_handler)) as client:
        result = get_advisories(["n8n"], since=None, mode="live", cache_dir=tmp_path, client=client)
    assert result.stale is False
    assert result.errors == []
    assert result.sources == {"n8n": "live"}
    assert len(result.advisories) == 2
    cache_file = tmp_path / "n8n.json"
    assert cache_file.exists()
    cached = json.loads(cache_file.read_text())
    assert [c["ghsa_id"] for c in cached] == ["GHSA-test-0001-aaaa", "GHSA-test-0002-bbbb"]


def _forbidden_handler(request: httpx.Request) -> httpx.Response:
    return httpx.Response(403, json={"message": "API rate limit exceeded"})


def test_http_403_falls_back_to_snapshot(tmp_path):
    with httpx.Client(transport=httpx.MockTransport(_forbidden_handler)) as client:
        result = get_advisories(
            ["n8n"], since=None, mode="live", cache_dir=tmp_path, snapshot_dir=SNAPSHOT_DIR, client=client
        )
    assert result.stale is True
    assert result.sources == {"n8n": "snapshot"}
    assert any("n8n" in e and "403" in e and "snapshot" in e for e in result.errors)
    assert len(result.advisories) == len(load_snapshot("n8n", dir=str(SNAPSHOT_DIR)))


def test_http_403_falls_back_to_cache_before_snapshot(tmp_path):
    cached = load_snapshot("n8n", dir=str(SNAPSHOT_DIR))[:1]
    (tmp_path / "n8n.json").write_text(
        json.dumps([a.model_dump(mode="json") for a in cached]), encoding="utf-8"
    )
    with httpx.Client(transport=httpx.MockTransport(_forbidden_handler)) as client:
        result = get_advisories(
            ["n8n"], since=None, mode="live", cache_dir=tmp_path, snapshot_dir=SNAPSHOT_DIR, client=client
        )
    assert result.stale is True
    assert result.sources == {"n8n": "cache"}
    assert any("n8n" in e and "cache" in e for e in result.errors)
    assert [a.ghsa_id for a in result.advisories] == [cached[0].ghsa_id]


def test_transport_error_never_raises_for_one_product(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        if "/n8n/" in request.url.path:
            raise httpx.ConnectError("network down")
        return httpx.Response(200, json=[])

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = get_advisories(
            ["n8n", "flowise"], since=None, mode="live", cache_dir=tmp_path, snapshot_dir=SNAPSHOT_DIR, client=client
        )
    assert result.stale is True
    assert result.sources["n8n"] == "snapshot"
    assert result.sources["flowise"] == "live"
    assert any("n8n" in e for e in result.errors)
    assert all(a.product == "n8n" for a in result.advisories)  # flowise returned []


def test_unknown_product_reported_not_raised(tmp_path):
    result = get_advisories(["nope"], since=None, mode="snapshot", cache_dir=tmp_path, snapshot_dir=SNAPSHOT_DIR)
    assert result.stale is True
    assert result.errors
    assert result.advisories == []


# --- async concurrent fetch ----------------------------------------------------


async def test_async_live_fetch_maps_fields():
    async def handler(request: httpx.Request) -> httpx.Response:
        return _ok_handler(request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        advisories = await fetch_product_async("n8n", client=client)
    assert [a.ghsa_id for a in advisories] == ["GHSA-test-0001-aaaa", "GHSA-test-0002-bbbb"]


async def test_get_advisories_async_fetches_concurrently(tmp_path):
    async def slow_handler(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0.15)
        return httpx.Response(200, json=[])

    products = ["n8n", "flowise", "directus", "nocodb"]
    async with httpx.AsyncClient(transport=httpx.MockTransport(slow_handler)) as client:
        started = time.monotonic()
        result = await get_advisories_async(
            products, since=None, mode="live", cache_dir=tmp_path, client=client
        )
        elapsed = time.monotonic() - started

    assert result.stale is False
    assert result.errors == []
    assert result.sources == {product: "live" for product in products}
    assert all((tmp_path / f"{product}.json").exists() for product in products)
    # Sequential would take 4 * 0.15 = 0.6 s; concurrent takes about one delay.
    assert elapsed >= 0.13
    assert elapsed < 0.4


async def test_get_advisories_async_keeps_fallback_semantics(tmp_path):
    async def handler(request: httpx.Request) -> httpx.Response:
        if "/n8n-io/n8n/" in request.url.path:
            return httpx.Response(403, json={"message": "API rate limit exceeded"})
        return httpx.Response(200, json=[])

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await get_advisories_async(
            ["n8n", "flowise"],
            since=None,
            mode="live",
            cache_dir=tmp_path,
            snapshot_dir=SNAPSHOT_DIR,
            client=client,
        )
    assert result.stale is True
    assert result.sources == {"n8n": "snapshot", "flowise": "live"}
    assert any("n8n" in e and "403" in e and "snapshot" in e for e in result.errors)
    assert len(result.advisories) == len(load_snapshot("n8n", dir=str(SNAPSHOT_DIR)))
