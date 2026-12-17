"""Command-line interface: ``python -m rollcall <command>``.

Commands: ``synth``, ``fetch``, ``run``, ``eval``, ``savings``, ``probe``, ``serve``, ``mcp``.
API keys are read from environment variables only (``FIREWORKS_API_KEY`` or the file
named by ``ROLLCALL_FIREWORKS_KEY_FILE``) and are never printed.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Sequence

import httpx

from .advisories import get_advisories
from .catalog import PRODUCTS
from .nexus import DEFAULT_MODEL, NexusClient
from .pipeline import DEFAULT_SINCE, RunConfig, run
from .probe import ProbeNotAllowed, load_allowlist, probe_n8n
from .savings import SavingsReport, query_savings
from .store import Store

ACCOUNT_ENV = "ROLLCALL_FIREWORKS_ACCOUNT"
SUBCOMMANDS = ("synth", "fetch", "run", "eval", "savings", "probe", "serve", "mcp")


# --- shared helpers ------------------------------------------------------------------


def _parse_date(value: str) -> date:
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid date {value!r} (expected YYYY-MM-DD)") from exc


def read_api_key() -> str | None:
    """Read the Fireworks key from ``FIREWORKS_API_KEY`` or ``ROLLCALL_FIREWORKS_KEY_FILE``."""
    key = os.environ.get("FIREWORKS_API_KEY", "").strip()
    if key:
        return key
    key_file = os.environ.get("ROLLCALL_FIREWORKS_KEY_FILE", "").strip()
    if key_file:
        try:
            return Path(key_file).expanduser().read_text(encoding="utf-8").strip() or None
        except OSError:
            return None
    return None


def _err(message: str) -> None:
    print(message, file=sys.stderr)


# --- synth ---------------------------------------------------------------------------


def cmd_synth(args: argparse.Namespace) -> int:
    from .synth import generate

    summary = generate(out_dir=args.out_dir, seed=args.seed)
    print(f"Generated synthetic agency in {args.out_dir}")
    print(f"  clients:  {summary.get('clients')}")
    products = summary.get("products") or {}
    if products:
        print("  products: " + ", ".join(f"{k}={v}" for k, v in sorted(products.items())))
    return 0


# --- fetch ---------------------------------------------------------------------------


def cmd_fetch(args: argparse.Namespace) -> int:
    feed = get_advisories(
        list(PRODUCTS.keys()),
        since=args.since,
        mode="live",
        cache_dir=args.cache_dir,
        snapshot_dir=args.snapshot_dir,
    )
    counts: dict[str, int] = {key: 0 for key in PRODUCTS}
    for advisory in feed.advisories:
        counts[advisory.product] = counts.get(advisory.product, 0) + 1
    print(f"Advisories since {args.since.isoformat() if args.since else 'all time'}:")
    for key in PRODUCTS:
        source = feed.sources.get(key, "-")
        print(f"  {key:<10} {counts.get(key, 0):>3}  ({source})")
    print(f"  {'total':<10} {len(feed.advisories):>3}")
    print(f"stale: {'yes' if feed.stale else 'no'}")
    for message in feed.errors:
        _err(f"  ! {message}")
    return 0


# --- run -----------------------------------------------------------------------------


def cmd_run(args: argparse.Namespace) -> int:
    store = None
    if args.db:
        db_path = Path(args.db)
        if str(db_path) != ":memory:":
            db_path.parent.mkdir(parents=True, exist_ok=True)
        store = Store(db_path)

    cfg = RunConfig(
        agency_dir=args.agency_dir,
        since=args.since,
        advisories_mode="live" if args.live_advisories else "snapshot",
        allowlist_path=args.allowlist,
        store=store,
    )

    errors: list[str] = []

    def emit(event: dict[str, Any]) -> None:
        if event.get("type") == "error":
            errors.append(f"{event.get('where')}: {event.get('message')}")

    try:
        summary = asyncio.run(run(cfg, emit))
    except RuntimeError as exc:
        _err(f"error: {exc}")
        return 1

    print(f"Run {summary.run_id}")
    print(f"  stale advisories: {'yes' if summary.stale else 'no'}")
    print("  clients by status (verdicts):")
    for status, count in summary.status_counts.items():
        print(f"    {status:<15} {count:>4}")
    print(f"  clients affected: {summary.clients_affected}")
    print("  models used:")
    if summary.models_used:
        for model, count in sorted(summary.models_used.items()):
            print(f"    {model:<40} {count:>4}")
    else:
        print("    (none)")
    print(f"  calls: {summary.calls}  errors: {summary.errors}")
    print(f"  cost: ${summary.total_cost_usd:.6f}")
    print(f"  wall time: {summary.wall_seconds:.2f}s")
    for message in errors:
        _err(f"  ! {message}")
    return 0


# --- eval ----------------------------------------------------------------------------


def cmd_eval(args: argparse.Namespace) -> int:
    from .evaluate import EvalConfig, METRIC_KEYS, run_eval

    datasets = getattr(args, "dataset", None)
    if not datasets and getattr(args, "agency_dir", None):
        datasets = [args.agency_dir]
    cfg = EvalConfig(
        agency_dir=args.agency_dir or "data/agency",
        datasets=datasets,
        runs=args.runs,
        concurrency=args.concurrency,
        results_dir=args.results_dir,
        results_md=args.results_md,
    )
    try:
        report = asyncio.run(run_eval(cfg))
    except RuntimeError as exc:
        _err(f"error: {exc}")
        return 1

    print(
        f"Extraction evaluation — {report['runs']} run(s) over {report['clients']} clients "
        f"in {len(report.get('datasets') or {})} dataset(s)"
    )
    print(f"Model option: {report['model_option']}")
    for name, dataset in (report.get("datasets") or {}).items():
        print(f"\nDataset: {name} ({dataset.get('clients', 0)} clients, "
              f"{dataset.get('runs', 0)} run(s))")
        print(f"{'metric':<24} {'mean':>10} {'min':>10} {'max':>10}")
        for key in METRIC_KEYS:
            entry = dataset["aggregate"].get(key)
            if entry is None:
                continue
            print(f"{key:<24} {entry['mean']:>10.4g} {entry['min']:>10.4g} {entry['max']:>10.4g}")
        patterns = dataset.get("patterns") or []
        if patterns:
            print("  patterns:")
            for row in patterns:
                print(
                    f"    {row['pattern']:<28} {row['clients']:>3} clients  "
                    f"{row['fully_correct_facts'] * 100:>5.1f}% facts fully correct"
                )
        redteam = dataset.get("redteam") or {}
        if redteam.get("attacks_total", 0) > 0:
            print(
                f"  red-team: {redteam['attacks_total']} attacks, "
                f"{redteam.get('succeeded', 0):g} succeeded, "
                f"{redteam.get('blocked', 0):g} blocked"
            )
    written = report.get("written") or {}
    if written:
        print(f"JSON: {written.get('json')}")
        print(f"Markdown: {written.get('markdown')}")
    return 0


# --- savings -------------------------------------------------------------------------


def _fmt_money(value: float) -> str:
    return f"${value:.4f}"


def _fmt_fraction(value: float | None) -> str:
    if value is None:
        return "-"
    return f"{value * 100:.1f}%"


def _print_savings_table(
    label: str, period: str, report: SavingsReport
) -> None:
    if report.error:
        _err(f"{label}: savings query failed: {report.error}")
        return
    print(f"\n{label} ({period})")
    header = f"  {'model':<32} {'actual':>12} {'baseline':>12} {'savings':>12} {'savings %':>10} {'cache hit':>10}"
    print(header)
    if not report.rows:
        print("  (no rows)")
    for row in report.rows:
        name = row.model or row.user or row.start_date or "(unattributed)"
        print(
            f"  {name:<32} {_fmt_money(row.actual_total_cost):>12} "
            f"{_fmt_money(row.baseline_cost):>12} {_fmt_money(row.estimated_savings):>12} "
            f"{_fmt_fraction(row.estimated_savings_fraction):>10} "
            f"{_fmt_fraction(row.cache_hit_rate_fraction):>10}"
        )
    if report.total is not None:
        total = report.total
        print(
            f"  {'TOTAL':<32} {_fmt_money(total.actual_total_cost):>12} "
            f"{_fmt_money(total.baseline_cost):>12} {_fmt_money(total.estimated_savings):>12} "
            f"{_fmt_fraction(total.estimated_savings_fraction):>10} "
            f"{_fmt_fraction(total.cache_hit_rate_fraction):>10}"
        )


def cmd_savings(args: argparse.Namespace) -> int:
    account_id = os.environ.get(ACCOUNT_ENV, "").strip()
    if not account_id:
        _err(f"error: set {ACCOUNT_ENV} to the Fireworks account id")
        return 2
    api_key = read_api_key()
    if not api_key:
        _err("error: no Fireworks API key (set FIREWORKS_API_KEY or ROLLCALL_FIREWORKS_KEY_FILE)")
        return 2

    baseline = None
    if args.baseline:
        if ":" not in args.baseline:
            _err("error: --baseline must look like PROVIDER:MODEL_ID (e.g. PROVIDER_ANTHROPIC:claude-opus-5-5)")
            return 2
        provider, model_id = args.baseline.split(":", 1)
        baseline = {"provider": provider, "id": model_id}

    group_by = tuple(g.strip() for g in args.group_by.split(",") if g.strip()) or ("MODEL",)
    today = datetime.now(timezone.utc).date()
    week_start = today - timedelta(days=today.weekday())

    async def gather() -> tuple[SavingsReport, SavingsReport]:
        async with httpx.AsyncClient(timeout=30) as client:
            today_report = await query_savings(
                api_key,
                account_id,
                start=today,
                end=today,
                group_by=group_by,
                scope=args.scope,
                baseline=baseline,
                client=client,
            )
            week_report = await query_savings(
                api_key,
                account_id,
                start=week_start,
                end=today,
                group_by=group_by,
                scope=args.scope,
                baseline=baseline,
                client=client,
            )
        return today_report, week_report

    today_report, week_report = asyncio.run(gather())
    print(
        f"Fireworks Nexus savings — account {account_id} "
        f"(scope {args.scope}, group by {','.join(group_by)})"
    )
    _print_savings_table("Today", today.isoformat(), today_report)
    _print_savings_table(
        "This week", f"{week_start.isoformat()}..{today.isoformat()}", week_report
    )
    if today_report.error or week_report.error:
        return 1
    return 0


# --- probe ---------------------------------------------------------------------------


def cmd_probe(args: argparse.Namespace) -> int:
    try:
        allowlist = load_allowlist(args.allowlist)
    except Exception as exc:
        _err(f"error: could not load allow-list: {exc}")
        return 2

    async def go():
        return await probe_n8n(args.host_label, allowlist)

    try:
        result = asyncio.run(go())
    except ProbeNotAllowed as exc:
        _err(f"refused: {exc}")
        return 2
    except Exception as exc:
        _err(f"error: {exc}")
        return 1

    print(f"host: {result.host}")
    print(f"version: {result.version if result.version is not None else '-'}")
    print(f"method: {result.method}")
    print(f"owner_setup_pending: {result.owner_setup_pending}")
    print(f"evidence_url: {result.evidence_url or '-'}")
    if result.snippet:
        print(f"snippet: {result.snippet}")
    if result.error:
        print(f"error: {result.error}")
    return 0


# --- serve ---------------------------------------------------------------------------


def cmd_serve(args: argparse.Namespace) -> int:
    try:
        from .app import create_app  # imported lazily: the UI is optional
    except ImportError:
        _err(
            "error: the web UI module rollcall.app is not available in this build; "
            "use the CLI subcommands (synth, fetch, run, eval, savings, probe) instead."
        )
        return 1
    try:
        import uvicorn
    except ImportError:
        _err("error: uvicorn is not installed")
        return 1
    app = create_app()
    print(f"Serving Rollcall on http://{args.host}:{args.port}")
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


# --- mcp -----------------------------------------------------------------------------


def cmd_mcp(args: argparse.Namespace) -> int:
    """Start the read-only MCP server over stdio (reads the SQLite store only)."""
    try:
        from .mcp_server import main as mcp_main
    except ImportError as exc:
        _err(f"error: the MCP server needs the 'mcp' package ({exc}); run `uv sync`")
        return 1
    return mcp_main()


# --- parser --------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rollcall",
        description=(
            "Rollcall — take the roll call of an agency's clients when a security advisory drops "
            f"(Fireworks Nexus Auto, model={DEFAULT_MODEL!r}, open-weight models only)."
        ),
    )
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    p_synth = sub.add_parser("synth", help="Regenerate the synthetic agency data (data/agency)")
    p_synth.add_argument("--out-dir", default="data/agency", help="output directory")
    p_synth.add_argument("--seed", type=int, default=1712, help="random seed")
    p_synth.set_defaults(func=cmd_synth)

    p_fetch = sub.add_parser("fetch", help="Fetch live vendor advisories and print counts")
    p_fetch.add_argument("--since", type=_parse_date, default=None, help="only advisories published on/after YYYY-MM-DD")
    p_fetch.add_argument("--cache-dir", default="data/cache", help="cache directory for live results")
    p_fetch.add_argument("--snapshot-dir", default="data/advisories-snapshot", help="snapshot fallback directory")
    p_fetch.set_defaults(func=cmd_fetch)

    p_run = sub.add_parser("run", help="Run the full pipeline and print a summary table")
    p_run.add_argument("--since", type=_parse_date, default=DEFAULT_SINCE, help="only advisories published on/after YYYY-MM-DD")
    p_run.add_argument("--live-advisories", action="store_true", help="fetch advisories live instead of using the snapshot")
    p_run.add_argument("--allowlist", default="demo/probe-targets.json", help="probe allow-list file")
    p_run.add_argument("--db", default=None, help="SQLite database path (default: in-memory)")
    p_run.add_argument("--agency-dir", default="data/agency", help="synthetic agency directory")
    p_run.set_defaults(func=cmd_run)

    p_eval = sub.add_parser("eval", help="Evaluate extraction accuracy against ground truth")
    p_eval.add_argument("--runs", type=int, default=3, help="number of evaluation runs (default 3)")
    p_eval.add_argument("--concurrency", type=int, default=8, help="concurrent extraction calls (default 8)")
    p_eval.add_argument(
        "--dataset",
        action="append",
        default=None,
        help="dataset directory to evaluate (repeatable; default: all datasets that exist "
        "under data/agency, data/agency-hard, data/agency-redteam)",
    )
    p_eval.add_argument("--agency-dir", default=None, help="single dataset directory (legacy alias for --dataset)")
    p_eval.add_argument("--results-dir", default="eval/results", help="directory for JSON results")
    p_eval.add_argument("--results-md", default="eval/RESULTS.md", help="Markdown report path")
    p_eval.set_defaults(func=cmd_eval)

    p_savings = sub.add_parser("savings", help="Show today / this-week Fireworks Nexus savings")
    p_savings.add_argument("--group-by", default="MODEL", help="comma-separated dimensions (default MODEL)")
    p_savings.add_argument("--scope", default="SELF", help="usage scope (default SELF)")
    p_savings.add_argument("--baseline", default=None, help="baseline as PROVIDER:MODEL_ID")
    p_savings.set_defaults(func=cmd_savings)

    p_probe = sub.add_parser("probe", help="Probe one allow-listed n8n host")
    p_probe.add_argument("host_label", help="allow-list host label (not a URL)")
    p_probe.add_argument("--allowlist", default="demo/probe-targets.json", help="probe allow-list file")
    p_probe.set_defaults(func=cmd_probe)

    p_serve = sub.add_parser("serve", help="Serve the web UI (requires rollcall.app)")
    p_serve.add_argument("--host", default="127.0.0.1", help="bind host (default 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=8000, help="bind port (default 8000)")
    p_serve.set_defaults(func=cmd_serve)

    p_mcp = sub.add_parser(
        "mcp", help="Start the read-only MCP server over stdio (reads ROLLCALL_DB, never sends)"
    )
    p_mcp.set_defaults(func=cmd_mcp)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
