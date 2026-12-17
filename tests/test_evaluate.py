"""Extraction evaluation tests — offline, tiny fixture agency + FakeNexus."""

import json

import pytest

from rollcall.evaluate import (
    EvalConfig,
    aggregate_runs,
    load_ground_truth,
    run_eval,
    score_run,
)
from rollcall.models import CallRecord, Evidence, StackFact
from rollcall.nexus import FakeNexus

DOC_C001 = "2026-11-01_notes.txt"
DOC_C002 = "2026-11-02_notes.txt"

QUOTE_C001 = "Alpha runs n8n 2.41.5 on our Hetzner box."
QUOTE_C002 = "Beta runs n8n on their own VPS."
QUOTE_C002_OLD = "Beta ran n8n 2.0.0 last year before the move."
QUOTE_C002_DECOY = "They asked about Flowise once."


def write_agency(root, *, c002_text=None):
    agency = root / "agency"
    agency.mkdir(parents=True)
    c1 = agency / "c001_alpha"
    c1.mkdir()
    (c1 / DOC_C001).write_text(
        "Alpha runs n8n 2.41.5 on our Hetzner box.\n", encoding="utf-8"
    )
    c2 = agency / "c002_beta"
    c2.mkdir()
    text = c002_text or (
        "Beta runs n8n on their own VPS.\n"
        f"{QUOTE_C002_DECOY}\n"
    )
    (c2 / DOC_C002).write_text(text, encoding="utf-8")
    truth = {
        "c001": {
            "name": "Alpha",
            "facts": [
                {
                    "product": "n8n",
                    "version": "2.41.5",
                    "version_kind": "exact",
                    "hosting": "ours",
                    "host_label": "our Hetzner box",
                    "exposure": {"internet_exposed": None, "user_count": None, "owner_setup_pending": None},
                }
            ],
            "decoys": [],
        },
        "c002": {
            "name": "Beta",
            "facts": [
                {
                    "product": "n8n",
                    "version": None,
                    "version_kind": "unknown",
                    "hosting": "client",
                    "host_label": "their own VPS",
                    "exposure": {"internet_exposed": None, "user_count": None, "owner_setup_pending": None},
                }
            ],
            "decoys": ["flowise"],
        },
    }
    (agency / "ground_truth.json").write_text(json.dumps(truth), encoding="utf-8")
    return agency


def fact(product, version, hosting, doc_id, quote):
    return {
        "product": product,
        "version": version,
        "version_kind": "exact" if version else "unknown",
        "hosting": hosting,
        "host_label": None,
        "exposure": {"internet_exposed": None, "user_count": None, "owner_setup_pending": None},
        "evidence": [{"doc_id": doc_id, "quote": quote}],
    }


def perfect_handler(messages, purpose, client_id):
    if client_id == "c001":
        return {"facts": [fact("n8n", "2.41.5", "ours", DOC_C001, QUOTE_C001)]}
    if client_id == "c002":
        return {"facts": [fact("n8n", None, "client", DOC_C002, QUOTE_C002)]}
    raise AssertionError(f"unexpected client {client_id}")


# --- perfect run ---------------------------------------------------------------------


async def test_perfect_run_scores_f1_one_and_writes_reports(tmp_path):
    agency = write_agency(tmp_path)
    results_dir = tmp_path / "results"
    results_md = tmp_path / "RESULTS.md"
    cfg = EvalConfig(
        agency_dir=agency,
        runs=2,
        nexus=FakeNexus(perfect_handler),
        results_dir=results_dir,
        results_md=results_md,
    )
    report = await run_eval(cfg)

    assert report["runs"] == 2
    assert report["clients"] == 2
    assert report["model_option"] == "Nexus Auto, open-weight only"
    assert "fictional" in report["data_note"]

    agg = report["aggregate"]
    assert agg["product_precision"]["mean"] == 1.0
    assert agg["product_recall"]["mean"] == 1.0
    assert agg["product_f1"]["mean"] == 1.0
    assert agg["product_f1"]["min"] == 1.0 and agg["product_f1"]["max"] == 1.0
    assert agg["version_accuracy"]["mean"] == 1.0
    assert agg["hosting_accuracy"]["mean"] == 1.0
    assert agg["hallucinated_versions"]["mean"] == 0
    assert agg["missed_versions"]["mean"] == 0
    assert agg["decoy_false_positives"]["mean"] == 0
    assert agg["rejected_facts"]["mean"] == 0
    assert agg["truly_wrong_rejected"]["mean"] == 0
    assert agg["calls"]["mean"] == 2
    assert report["served_models"] == {"fake": 4}

    assert len(report["run_details"]) == 2
    assert report["run_details"][0]["mismatches"] == []
    assert len(report["run_details"][0]["clients"]) == 2

    json_files = list(results_dir.glob("*.json"))
    assert len(json_files) == 1
    saved = json.loads(json_files[0].read_text(encoding="utf-8"))
    assert saved["aggregate"]["product_f1"]["mean"] == 1.0
    assert "run_details" in saved

    md = results_md.read_text(encoding="utf-8")
    assert "Nexus Auto, open-weight only" in md
    assert "Synthetic" in md
    assert "**Runs:** 2" in md
    assert "No mismatches in the last run." in md


# --- hallucinated version, missed version, decoy ----------------------------------------


async def test_hallucinated_version_is_counted(tmp_path):
    agency = write_agency(
        tmp_path,
        c002_text=f"{QUOTE_C002}\n{QUOTE_C002_OLD}\n{QUOTE_C002_DECOY}\n",
    )

    def handler(messages, purpose, client_id):
        if client_id == "c001":
            return {"facts": [fact("n8n", "2.41.5", "ours", DOC_C001, QUOTE_C001)]}
        # Truth says version None, but the model reports 2.0.0 (and the quote backs it).
        return {"facts": [fact("n8n", "2.0.0", "client", DOC_C002, QUOTE_C002_OLD)]}

    report = await run_eval(
        EvalConfig(
            agency_dir=agency,
            runs=1,
            nexus=FakeNexus(handler),
            results_dir=tmp_path / "results",
            results_md=tmp_path / "RESULTS.md",
        )
    )
    metrics = report["run_details"][0]["metrics"]
    assert metrics["hallucinated_versions"] == 1
    assert metrics["missed_versions"] == 0
    assert metrics["version_accuracy"] == 1.0  # only truth facts WITH a version count
    mismatches = report["run_details"][0]["mismatches"]
    assert len(mismatches) == 1
    assert mismatches[0]["client_id"] == "c002"
    assert mismatches[0]["field"] == "version"
    assert mismatches[0]["truth"] is None
    assert mismatches[0]["got"] == "2.0.0"
    assert mismatches[0]["evidence_quote"] == QUOTE_C002_OLD


async def test_missed_version_is_counted(tmp_path):
    agency = write_agency(tmp_path)

    def handler(messages, purpose, client_id):
        if client_id == "c001":
            return {"facts": [fact("n8n", None, "ours", DOC_C001, "Alpha runs n8n")]}
        return {"facts": [fact("n8n", None, "client", DOC_C002, QUOTE_C002)]}

    report = await run_eval(
        EvalConfig(
            agency_dir=agency,
            runs=1,
            nexus=FakeNexus(handler),
            results_dir=tmp_path / "results",
            results_md=tmp_path / "RESULTS.md",
        )
    )
    metrics = report["run_details"][0]["metrics"]
    assert metrics["missed_versions"] == 1
    assert metrics["hallucinated_versions"] == 0
    assert metrics["version_accuracy"] == 0.0
    version_mismatches = [
        m for m in report["run_details"][0]["mismatches"] if m["field"] == "version"
    ]
    assert len(version_mismatches) == 1
    assert version_mismatches[0]["truth"] == "2.41.5"
    assert version_mismatches[0]["got"] is None


async def test_decoy_false_positive_is_counted(tmp_path):
    agency = write_agency(tmp_path)

    def handler(messages, purpose, client_id):
        if client_id == "c001":
            return {"facts": [fact("n8n", "2.41.5", "ours", DOC_C001, QUOTE_C001)]}
        return {
            "facts": [
                fact("n8n", None, "client", DOC_C002, QUOTE_C002),
                fact("flowise", None, "unknown", DOC_C002, QUOTE_C002_DECOY),
            ]
        }

    report = await run_eval(
        EvalConfig(
            agency_dir=agency,
            runs=1,
            nexus=FakeNexus(handler),
            results_dir=tmp_path / "results",
            results_md=tmp_path / "RESULTS.md",
        )
    )
    metrics = report["run_details"][0]["metrics"]
    assert metrics["decoy_false_positives"] == 1
    assert metrics["product_precision"] == pytest.approx(2 / 3, rel=1e-5)  # 2 TP of 3 predictions
    assert metrics["product_recall"] == 1.0
    assert metrics["product_f1"] == pytest.approx(2 * (2 / 3) * 1.0 / (5 / 3), rel=1e-5)
    product_mismatches = [
        m for m in report["run_details"][0]["mismatches"] if m["field"] == "product"
    ]
    assert len(product_mismatches) == 1
    assert product_mismatches[0]["client_id"] == "c002"
    assert product_mismatches[0]["truth"] is None
    assert product_mismatches[0]["got"] == "flowise"
    assert product_mismatches[0]["evidence_quote"] == QUOTE_C002_DECOY
    md = (tmp_path / "RESULTS.md").read_text(encoding="utf-8")
    assert "flowise" in md


# --- rejected facts & direct scoring ----------------------------------------------------


def test_rejected_facts_counts_truly_wrong_only(tmp_path):
    truth = load_ground_truth(write_agency(tmp_path))
    # Build facts directly: one rejected real product, one rejected invented product.
    verified_fact = StackFact(
        client_id="c001",
        product="n8n",
        version="2.41.5",
        version_kind="exact",
        hosting="ours",
        evidence=[Evidence(doc_id=DOC_C001, quote=QUOTE_C001)],
        verified=True,
    )
    rejected_real = StackFact(
        client_id="c002",
        product="n8n",
        version=None,
        version_kind="unknown",
        hosting="client",
        evidence=[],
        verified=False,
        rejected_reason="product not in evidence",
    )
    rejected_invented = StackFact(
        client_id="c002",
        product="zapier",
        version=None,
        version_kind="unknown",
        hosting="unknown",
        evidence=[],
        verified=False,
        rejected_reason="unknown product",
    )
    record = CallRecord(
        call_id="x",
        run_id="r",
        purpose="extract",
        client_id="c001",
        served_model="model-a",
        latency_ms=100,
        cost_usd=0.002,
        status="ok",
        created_at="2026-12-17T00:00:00Z",
    )
    scored = score_run(
        truth,
        {"c001": [verified_fact], "c002": [rejected_real, rejected_invented]},
        [record],
        n_clients=2,
    )
    assert scored["metrics"]["rejected_facts"] == 2
    assert scored["metrics"]["truly_wrong_rejected"] == 1
    assert scored["metrics"]["product_recall"] == 0.5  # c002 n8n missed
    assert scored["metrics"]["cost_per_client_usd"] == 0.001
    assert scored["metrics"]["latency_p50_ms"] == 100.0
    assert scored["served_models"] == {"model-a": 1}


def test_aggregate_runs_mean_min_max():
    agg = aggregate_runs(
        [
            {"product_f1": 1.0, "calls": 60},
            {"product_f1": 0.5, "calls": 60},
            {"product_f1": 0.75, "calls": 58},
        ]
    )
    assert agg["product_f1"] == {"mean": 0.75, "min": 0.5, "max": 1.0}
    assert agg["calls"] == {"mean": 59.333333, "min": 58.0, "max": 60.0}
