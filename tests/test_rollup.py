"""Pure-function tests for the per-client rollup."""

from datetime import datetime, timezone

from rollcall.models import Advisory, Client, StackFact, Verdict
from rollcall.pipeline import rollup

T0 = datetime(2026, 12, 10, 8, 0, tzinfo=timezone.utc)


def client(client_id: str, name: str = "Test Client") -> Client:
    return Client(client_id=client_id, name=name, docs=[])


def fact(
    client_id: str,
    product: str = "n8n",
    *,
    version: str | None = "2.41.3",
    hosting: str = "ours",
    host_label: str | None = "our box",
    verified: bool = True,
) -> StackFact:
    return StackFact(
        client_id=client_id,
        product=product,
        version=version,
        version_kind="exact" if version else "unknown",
        hosting=hosting,
        host_label=host_label,
        evidence=[],
        verified=verified,
    )


def verdict(
    client_id: str,
    ghsa_id: str,
    *,
    product: str = "n8n",
    status: str = "AFFECTED",
    exploitability: str = "UNKNOWN",
    version: str | None = "2.41.3",
    fixed_in: str | None = None,
    reasons: list[str] | None = None,
    probe: dict | None = None,
) -> Verdict:
    return Verdict(
        client_id=client_id,
        product=product,
        ghsa_id=ghsa_id,
        status=status,
        exploitability=exploitability,
        version=version,
        fixed_in=fixed_in,
        reasons=reasons or [],
        probe=probe,
    )


def advisory(ghsa_id: str, published: datetime, product: str = "n8n") -> Advisory:
    return Advisory(
        ghsa_id=ghsa_id,
        cve_id=None,
        product=product,
        severity="high",
        cvss_score=None,
        summary="s",
        description="d",
        published_at=published,
        updated_at=published,
        url="https://example.test/" + ghsa_id,
        ranges=[],
    )


def test_worst_status_ordering_and_exploitability():
    facts = [
        fact("c1", "n8n", version="2.41.3"),
        fact("c1", "flowise", version=None),
        fact("c1", "directus", hosting="vendor_cloud", version=None),
    ]
    verdicts = [
        verdict("c1", "GHSA-1", product="n8n", status="NOT_AFFECTED", fixed_in=None),
        verdict(
            "c1",
            "GHSA-2",
            product="n8n",
            status="AFFECTED",
            exploitability="MEDIUM",
            fixed_in="2.41.4",
        ),
        verdict(
            "c1",
            "GHSA-3",
            product="n8n",
            status="AFFECTED",
            exploitability="HIGH",
            fixed_in="2.42.1",
        ),
        verdict("c1", "GHSA-4", product="flowise", status="CHECK_VERSION", version=None),
        verdict("c1", "GHSA-5", product="directus", status="VENDOR_MANAGED", version=None),
    ]

    rollups = rollup(verdicts, facts, [client("c1", "Alder Bakery")])
    assert len(rollups) == 1
    result = rollups[0]
    assert result.client_name == "Alder Bakery"
    assert result.status == "AFFECTED"

    by_product = {item.product: item for item in result.products}
    assert by_product["n8n"].status == "AFFECTED"
    assert by_product["n8n"].exploitability == "HIGH"
    assert by_product["flowise"].status == "CHECK_VERSION"
    assert by_product["flowise"].exploitability == "UNKNOWN"
    assert by_product["directus"].status == "VENDOR_MANAGED"
    assert by_product["directus"].exploitability == "UNKNOWN"
    # Worst product first.
    assert result.products[0].product == "n8n"


def test_fixed_in_is_highest_needed_to_clear_all_affecting():
    facts = [fact("c1", version="2.41.3")]
    verdicts = [
        verdict("c1", "GHSA-1", status="AFFECTED", fixed_in="2.41.4"),
        verdict("c1", "GHSA-2", status="AFFECTED", fixed_in="2.49.0"),
        verdict("c1", "GHSA-3", status="AFFECTED", fixed_in=None),
    ]
    [result] = rollup(verdicts, facts, [client("c1")])
    product = result.products[0]
    assert product.fixed_in == "2.49.0"
    assert sorted(product.affecting_advisories) == ["GHSA-1", "GHSA-2", "GHSA-3"]


def test_probe_sourced_version():
    facts = [fact("c1", version="2.41.3")]
    verdicts = [
        verdict(
            "c1",
            "GHSA-1",
            status="AFFECTED",
            exploitability="HIGH",
            version="2.41.3",
            probe={"host": "n8n-a.harborpine.test", "version": "2.41.3", "method": "metrics"},
            reasons=["version 2.41.3 from live probe via metrics", "owner account was never created"],
        )
    ]
    [result] = rollup(verdicts, facts, [client("c1")])
    product = result.products[0]
    assert product.version == "2.41.3"
    assert product.version_source == "live probe"


def test_notes_version_and_no_version():
    facts = [
        fact("c1", "n8n", version="2.41.3"),
        fact("c1", "flowise", version=None),
    ]
    verdicts = [
        verdict("c1", "GHSA-1", product="n8n", status="NOT_AFFECTED"),
        verdict("c1", "GHSA-2", product="flowise", status="CHECK_VERSION", version=None),
    ]
    [result] = rollup(verdicts, facts, [client("c1")])
    by_product = {item.product: item for item in result.products}
    assert by_product["n8n"].version_source == "notes"
    assert by_product["flowise"].version_source is None
    assert by_product["flowise"].version is None


def test_vendor_managed_client():
    facts = [fact("c1", hosting="vendor_cloud", host_label="n8n Cloud", version=None)]
    verdicts = [
        verdict(
            "c1",
            "GHSA-1",
            status="VENDOR_MANAGED",
            version=None,
            reasons=["hosting is vendor cloud (n8n Cloud)", "vendor patches it"],
        )
    ]
    [result] = rollup(verdicts, facts, [client("c1")])
    assert result.status == "VENDOR_MANAGED"
    product = result.products[0]
    assert product.status == "VENDOR_MANAGED"
    assert product.hosting == "vendor_cloud"
    assert product.host_label == "n8n Cloud"
    assert product.version is None
    assert product.version_source is None
    assert product.affecting_advisories == []
    assert product.fixed_in is None
    assert product.exploitability == "UNKNOWN"
    assert product.reasons == ["hosting is vendor cloud (n8n Cloud)", "vendor patches it"]


def test_affecting_advisories_newest_first_and_reasons_top_three_deduped():
    facts = [fact("c1", version="2.41.3")]
    old = advisory("GHSA-old", datetime(2026, 11, 1, tzinfo=timezone.utc))
    new = advisory("GHSA-new", datetime(2026, 12, 10, tzinfo=timezone.utc))
    verdicts = [
        verdict(
            "c1",
            "GHSA-old",
            status="AFFECTED",
            fixed_in="2.41.4",
            reasons=["version 2.41.3", "inside a vulnerable range", "fixed in 2.41.4", "extra"],
        ),
        verdict(
            "c1",
            "GHSA-new",
            status="AFFECTED",
            fixed_in="2.42.1",
            reasons=["version 2.41.3", "fixed in 2.42.1"],
        ),
    ]
    [result] = rollup(verdicts, facts, [client("c1")], advisories=[old, new])
    product = result.products[0]
    assert product.affecting_advisories == ["GHSA-new", "GHSA-old"]
    assert len(product.reasons) == 3
    assert len(set(product.reasons)) == 3


def test_client_with_no_verdicts_and_rejected_facts_has_empty_products():
    facts = [fact("c1", verified=False)]
    rollups = rollup([], facts, [client("c1", "Nobody")])
    assert len(rollups) == 1
    assert rollups[0].status == "NOT_AFFECTED"
    assert rollups[0].products == []
