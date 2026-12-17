"""Extraction evaluation: Nexus Auto vs the synthetic agency's ground truth.

For each run, every client is extracted concurrently (one Nexus call per client)
with the real ``NexusClient`` (or an injected ``FakeNexus`` in tests). The
extracted, verified facts are scored against ``data/agency/ground_truth.json``:

* product detection precision / recall / F1 (per client-product pair);
* exact version accuracy on truth facts that have a version;
* hallucinated versions (fact has a version where truth has none);
* missed versions (truth has a version, extracted fact has none);
* hosting accuracy on matched products;
* decoy false positives (a decoy product extracted as a verified fact);
* rejected facts, and how many of those were truly wrong (not in the truth stack);
* latency p50 / p95 per call, cost per client (USD), served-model distribution.

Results are aggregated across runs (mean, min, max) and written to
``eval/results/<UTC timestamp>.json`` and ``eval/RESULTS.md``.
"""

from __future__ import annotations

import asyncio
import json
import math
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .agency import load_agency
from .extract import default_end_user_id, extract_client
from .models import CallRecord, Client, StackFact
from .nexus import FakeNexus, NexusClient

MODEL_OPTION = "Nexus Auto, open-weight only"
DATA_NOTE = (
    "Synthetic data: the agency (Harbor & Pine Automation) and all 60 clients are fictional."
)

METRIC_KEYS = (
    "product_precision",
    "product_recall",
    "product_f1",
    "version_accuracy",
    "hallucinated_versions",
    "missed_versions",
    "hosting_accuracy",
    "decoy_false_positives",
    "rejected_facts",
    "truly_wrong_rejected",
    "latency_p50_ms",
    "latency_p95_ms",
    "cost_per_client_usd",
    "total_cost_usd",
    "calls",
    "error_calls",
)


@dataclass
class EvalConfig:
    agency_dir: str | Path = "data/agency"
    runs: int = 3
    concurrency: int = 8
    nexus: NexusClient | FakeNexus | None = None
    results_dir: str | Path = "eval/results"
    results_md: str | Path = "eval/RESULTS.md"
    write_files: bool = True


# --- ground truth -------------------------------------------------------------------


def load_ground_truth(agency_dir: str | Path = "data/agency") -> dict[str, dict]:
    """Read ``ground_truth.json`` from the agency directory (empty dict if missing)."""
    path = Path(agency_dir) / "ground_truth.json"
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


# --- extraction ---------------------------------------------------------------------


async def extract_all(
    clients: list[Client],
    nexus: NexusClient | FakeNexus,
    *,
    concurrency: int = 8,
    run_id: str | None = None,
) -> tuple[dict[str, list[StackFact]], list[CallRecord]]:
    """Extract every client concurrently and return (facts by client id, call records)."""
    sem = asyncio.Semaphore(max(1, int(concurrency)))
    records: list[CallRecord] = []
    previous_on_call = getattr(nexus, "on_call", None)

    async def on_call(record: CallRecord) -> None:
        records.append(record)
        if previous_on_call is not None:
            result = previous_on_call(record)
            if asyncio.iscoroutine(result):
                await result

    async def one(client: Client) -> tuple[str, list[StackFact]]:
        async with sem:
            try:
                facts = await extract_client(
                    client,
                    nexus,
                    run_id=run_id,
                    end_user_id=default_end_user_id(client.client_id),
                )
            except Exception:
                # A failed client counts as "extracted nothing"; the error call record is kept.
                return client.client_id, []
        return client.client_id, facts

    try:
        setattr(nexus, "on_call", on_call)
        results = await asyncio.gather(*(one(client) for client in clients))
    finally:
        try:
            setattr(nexus, "on_call", previous_on_call)
        except Exception:  # pragma: noqa: BLE001 - never fail cleanup
            pass
    return {client_id: facts for client_id, facts in results}, records


# --- metrics ------------------------------------------------------------------------


def percentile(values: list[float], fraction: float) -> float:
    """Linear-interpolated percentile; ``fraction`` is in [0, 1] (0.5 = p50)."""
    if not values:
        return 0.0
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * fraction
    low = math.floor(position)
    high = math.ceil(position)
    if low == high:
        return ordered[int(position)]
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def _quote(fact: StackFact | None) -> str:
    if fact is None or not fact.evidence:
        return ""
    return fact.evidence[0].quote


def _truth_fact_map(truth: dict[str, dict]) -> dict[str, dict[str, dict]]:
    out: dict[str, dict[str, dict]] = {}
    for client_id, entry in truth.items():
        facts = entry.get("facts") if isinstance(entry, dict) else None
        by_product: dict[str, dict] = {}
        if isinstance(facts, list):
            for fact in facts:
                if isinstance(fact, dict) and isinstance(fact.get("product"), str):
                    by_product[fact["product"]] = fact
        out[client_id] = by_product
    return out


def _truth_decoys(truth: dict[str, dict]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for client_id, entry in truth.items():
        decoys = entry.get("decoys") if isinstance(entry, dict) else None
        out[client_id] = {d for d in decoys if isinstance(d, str)} if isinstance(decoys, list) else set()
    return out


def score_run(
    truth: dict[str, dict],
    extracted: dict[str, list[StackFact]],
    call_records: list[CallRecord],
    *,
    n_clients: int | None = None,
) -> dict[str, Any]:
    """Score one extraction run against ground truth.

    Returns ``{"metrics", "mismatches", "clients", "served_models"}`` where
    ``clients`` holds per-client detail (expected facts, extracted facts, cost,
    mismatches).
    """
    truth_map = _truth_fact_map(truth)
    decoys = _truth_decoys(truth)

    verified: dict[str, dict[str, StackFact]] = {}
    rejected: list[tuple[str, StackFact]] = []
    for client_id, facts in extracted.items():
        by_product: dict[str, StackFact] = {}
        for fact in facts:
            if fact.verified:
                by_product[fact.product] = fact
            else:
                rejected.append((client_id, fact))
        verified[client_id] = by_product

    # --- product detection -----------------------------------------------------------
    truth_pairs = {
        (client_id, product)
        for client_id, by_product in truth_map.items()
        for product in by_product
    }
    pred_pairs = {
        (client_id, product)
        for client_id, by_product in verified.items()
        for product in by_product
    }
    true_positives = truth_pairs & pred_pairs
    precision = (
        len(true_positives) / len(pred_pairs)
        if pred_pairs
        else (1.0 if not truth_pairs else 0.0)
    )
    recall = len(true_positives) / len(truth_pairs) if truth_pairs else 1.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0

    # --- versions ----------------------------------------------------------------------
    versioned_truth = 0
    version_exact = 0
    hallucinated = 0
    missed = 0
    for client_id, by_product in truth_map.items():
        preds = verified.get(client_id, {})
        for product, truth_fact in by_product.items():
            truth_version = truth_fact.get("version")
            pred_fact = preds.get(product)
            if truth_version is not None:
                versioned_truth += 1
                if pred_fact is not None and pred_fact.version == truth_version:
                    version_exact += 1
                if pred_fact is not None and pred_fact.version is None:
                    missed += 1
            else:
                if pred_fact is not None and pred_fact.version is not None:
                    hallucinated += 1
    version_accuracy = version_exact / versioned_truth if versioned_truth else 1.0

    # --- hosting -----------------------------------------------------------------------
    matched = 0
    hosting_matches = 0
    for client_id, by_product in truth_map.items():
        preds = verified.get(client_id, {})
        for product, truth_fact in by_product.items():
            pred_fact = preds.get(product)
            if pred_fact is None:
                continue
            matched += 1
            if pred_fact.hosting == truth_fact.get("hosting"):
                hosting_matches += 1
    hosting_accuracy = hosting_matches / matched if matched else 1.0

    # --- decoys & rejected facts ---------------------------------------------------------
    decoy_fps = 0
    for client_id, client_decoys in decoys.items():
        preds = verified.get(client_id, {})
        decoy_fps += sum(1 for product in client_decoys if product in preds)

    rejected_count = len(rejected)
    truly_wrong_rejected = sum(
        1
        for client_id, fact in rejected
        if fact.product not in truth_map.get(client_id, {})
    )

    # --- latency / cost / served models ----------------------------------------------------
    latencies = [float(record.latency_ms) for record in call_records]
    total_cost = round(sum(record.cost_usd for record in call_records), 8)
    client_count = n_clients if n_clients is not None else max(
        len(truth_map), len(extracted), 1
    )
    cost_per_client = round(total_cost / max(1, client_count), 8)
    served_models = Counter(
        record.served_model or "unknown" for record in call_records
    )

    metrics: dict[str, float] = {
        "product_precision": round(precision, 6),
        "product_recall": round(recall, 6),
        "product_f1": round(f1, 6),
        "version_accuracy": round(version_accuracy, 6),
        "hallucinated_versions": float(hallucinated),
        "missed_versions": float(missed),
        "hosting_accuracy": round(hosting_accuracy, 6),
        "decoy_false_positives": float(decoy_fps),
        "rejected_facts": float(rejected_count),
        "truly_wrong_rejected": float(truly_wrong_rejected),
        "latency_p50_ms": round(percentile(latencies, 0.5), 3),
        "latency_p95_ms": round(percentile(latencies, 0.95), 3),
        "cost_per_client_usd": cost_per_client,
        "total_cost_usd": total_cost,
        "calls": float(len(call_records)),
        "error_calls": float(sum(1 for r in call_records if r.status == "error")),
    }

    # --- mismatches & per-client detail ------------------------------------------------------
    mismatches: list[dict[str, Any]] = []
    clients_detail: list[dict[str, Any]] = []
    cost_by_client: dict[str, float] = defaultdict(float)
    calls_by_client: dict[str, int] = defaultdict(int)
    for record in call_records:
        if record.client_id:
            cost_by_client[record.client_id] += record.cost_usd
            calls_by_client[record.client_id] += 1

    all_client_ids = sorted(set(truth_map) | set(extracted))
    for client_id in all_client_ids:
        truth_facts = truth_map.get(client_id, {})
        pred_facts = verified.get(client_id, {})
        client_mismatches: list[dict[str, Any]] = []
        for product in sorted(set(truth_facts) | set(pred_facts)):
            truth_fact = truth_facts.get(product)
            pred_fact = pred_facts.get(product)
            if truth_fact is not None and pred_fact is None:
                client_mismatches.append(
                    {
                        "client_id": client_id,
                        "field": "product",
                        "truth": product,
                        "got": None,
                        "evidence_quote": "",
                    }
                )
                continue
            if pred_fact is not None and truth_fact is None:
                client_mismatches.append(
                    {
                        "client_id": client_id,
                        "field": "product",
                        "truth": None,
                        "got": product,
                        "evidence_quote": _quote(pred_fact),
                    }
                )
                continue
            assert truth_fact is not None and pred_fact is not None
            if truth_fact.get("version") != pred_fact.version:
                client_mismatches.append(
                    {
                        "client_id": client_id,
                        "field": "version",
                        "truth": truth_fact.get("version"),
                        "got": pred_fact.version,
                        "evidence_quote": _quote(pred_fact),
                    }
                )
            if truth_fact.get("hosting") != pred_fact.hosting:
                client_mismatches.append(
                    {
                        "client_id": client_id,
                        "field": "hosting",
                        "truth": truth_fact.get("hosting"),
                        "got": pred_fact.hosting,
                        "evidence_quote": _quote(pred_fact),
                    }
                )
        mismatches.extend(client_mismatches)

        extracted_facts = extracted.get(client_id, [])
        clients_detail.append(
            {
                "client_id": client_id,
                "expected": [
                    {
                        "product": product,
                        "version": fact.get("version"),
                        "hosting": fact.get("hosting"),
                    }
                    for product, fact in sorted(truth_facts.items())
                ],
                "extracted": [
                    {
                        "product": fact.product,
                        "version": fact.version,
                        "hosting": fact.hosting,
                        "verified": fact.verified,
                        "rejected_reason": fact.rejected_reason,
                        "evidence_quote": _quote(fact),
                        "served_model": fact.served_model,
                    }
                    for fact in extracted_facts
                ],
                "mismatches": client_mismatches,
                "cost_usd": round(cost_by_client.get(client_id, 0.0), 8),
                "calls": calls_by_client.get(client_id, 0),
            }
        )

    return {
        "metrics": metrics,
        "mismatches": mismatches,
        "clients": clients_detail,
        "served_models": dict(sorted(served_models.items())),
    }


def aggregate_runs(run_metrics: list[dict[str, float]]) -> dict[str, dict[str, float]]:
    """Aggregate metric dicts across runs into ``{metric: {mean, min, max}}``."""
    keys: list[str] = []
    seen: set[str] = set()
    for key in METRIC_KEYS:
        if any(key in metrics for metrics in run_metrics):
            keys.append(key)
            seen.add(key)
    for metrics in run_metrics:
        for key in metrics:
            if key not in seen:
                keys.append(key)
                seen.add(key)

    aggregate: dict[str, dict[str, float]] = {}
    for key in keys:
        values = [float(metrics[key]) for metrics in run_metrics if key in metrics]
        if not values:
            continue
        aggregate[key] = {
            "mean": round(sum(values) / len(values), 6),
            "min": round(min(values), 6),
            "max": round(max(values), 6),
        }
    return aggregate


# --- report rendering ---------------------------------------------------------------


def _fmt_value(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, float):
        return f"{value:g}"
    return str(value)


def _md_escape(text: str, limit: int = 160) -> str:
    flat = " ".join(str(text).split())
    if len(flat) > limit:
        flat = flat[: limit - 1] + "…"
    return flat.replace("|", "\\|")


def render_results_md(report: dict[str, Any]) -> str:
    """Render the readable RESULTS.md for an evaluation report."""
    lines: list[str] = []
    lines.append(f"# Extraction evaluation — {report['date']}")
    lines.append("")
    lines.append(f"- **Model option:** {report['model_option']} (`model=\"auto\"`)")
    lines.append(f"- **Runs:** {report['runs']}")
    lines.append(f"- **Clients:** {report['clients']}")
    lines.append(f"- **Data:** {report['data_note']}")
    lines.append(f"- **Generated (UTC):** {report['generated_at']}")
    lines.append("")
    lines.append("## Metrics (aggregate across runs)")
    lines.append("")
    lines.append("| Metric | Mean | Min | Max |")
    lines.append("|---|---:|---:|---:|")
    for key in METRIC_KEYS:
        entry = report["aggregate"].get(key)
        if entry is None:
            continue
        lines.append(
            f"| {key} | {entry['mean']:.4g} | {entry['min']:.4g} | {entry['max']:.4g} |"
        )
    lines.append("")
    lines.append("## Served models (all runs)")
    lines.append("")
    lines.append("| Model | Calls |")
    lines.append("|---|---:|")
    served = report.get("served_models") or {}
    if served:
        for model, count in sorted(served.items()):
            lines.append(f"| {_md_escape(model)} | {count} |")
    else:
        lines.append("| (none) | 0 |")
    lines.append("")

    last_run = report["run_details"][-1] if report.get("run_details") else None
    mismatches = last_run.get("mismatches", []) if last_run else []
    lines.append(f"## Mismatches — last run ({len(mismatches)})")
    lines.append("")
    if mismatches:
        lines.append("| Client | Field | Truth | Got | Evidence quote |")
        lines.append("|---|---|---|---|---|")
        for item in mismatches:
            lines.append(
                "| {client} | {field} | {truth} | {got} | {quote} |".format(
                    client=_md_escape(item.get("client_id") or ""),
                    field=_md_escape(item.get("field") or ""),
                    truth=_md_escape(_fmt_value(item.get("truth"))),
                    got=_md_escape(_fmt_value(item.get("got"))),
                    quote=_md_escape(item.get("evidence_quote") or "", limit=140),
                )
            )
    else:
        lines.append("No mismatches in the last run.")
    lines.append("")
    return "\n".join(lines)


# --- orchestration ------------------------------------------------------------------


async def run_eval(cfg: EvalConfig | None = None) -> dict[str, Any]:
    """Run the extraction evaluation and write the JSON + Markdown reports."""
    cfg = cfg or EvalConfig()
    started = time.monotonic()
    clients = load_agency(cfg.agency_dir)
    truth = load_ground_truth(cfg.agency_dir)

    nexus = cfg.nexus
    owns_nexus = nexus is None
    if nexus is None:
        nexus = NexusClient.from_env()

    run_details: list[dict[str, Any]] = []
    all_served: Counter[str] = Counter()
    try:
        for index in range(max(1, int(cfg.runs))):
            run_id = f"eval-{index + 1}"
            extracted, records = await extract_all(
                clients, nexus, concurrency=cfg.concurrency, run_id=run_id
            )
            scored = score_run(truth, extracted, records, n_clients=len(clients))
            all_served.update(scored["served_models"])
            run_details.append(
                {
                    "run": index + 1,
                    "metrics": scored["metrics"],
                    "served_models": scored["served_models"],
                    "mismatches": scored["mismatches"],
                    "clients": scored["clients"],
                }
            )
    finally:
        if owns_nexus:
            try:
                await nexus.aclose()
            except Exception:  # pragma: no cover
                pass

    now = datetime.now(timezone.utc)
    report: dict[str, Any] = {
        "date": now.date().isoformat(),
        "generated_at": now.isoformat(),
        "model_option": MODEL_OPTION,
        "data_note": DATA_NOTE,
        "runs": len(run_details),
        "clients": len(clients),
        "config": {
            "agency_dir": str(cfg.agency_dir),
            "runs": cfg.runs,
            "concurrency": cfg.concurrency,
            "wall_seconds": round(time.monotonic() - started, 3),
        },
        "aggregate": aggregate_runs([detail["metrics"] for detail in run_details]),
        "served_models": dict(sorted(all_served.items())),
        "run_details": run_details,
    }

    if cfg.write_files:
        results_dir = Path(cfg.results_dir)
        results_dir.mkdir(parents=True, exist_ok=True)
        timestamp = now.strftime("%Y%m%dT%H%M%SZ")
        json_path = results_dir / f"{timestamp}.json"
        json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        md_path = Path(cfg.results_md)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(render_results_md(report), encoding="utf-8")
        report["written"] = {"json": str(json_path), "markdown": str(md_path)}

    return report
