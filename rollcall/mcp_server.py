"""Read-only MCP server for Rollcall (stdio).

An agency's own AI assistant (Claude Code, Claude Desktop, Cursor, ...) can ask
questions about the last Rollcall run. Every tool only reads the local SQLite
store (``ROLLCALL_DB``, default ``data/runs/rollcall.sqlite``); it never calls
Nexus, GitHub or the probe, and it never sends anything.

Run with ``python -m rollcall mcp``.
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from .models import StackFact, Verdict
from .store import Store

DEFAULT_DB = "data/runs/rollcall.sqlite"

_STATUS_RANK = {"AFFECTED": 0, "CHECK_VERSION": 1, "VENDOR_MANAGED": 2, "NOT_AFFECTED": 3}
_EXPLOITABILITY_RANK = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "UNKNOWN": 3}

_READ_ONLY_NOTE = (
    "Read-only: reads the local Rollcall SQLite store and never calls Nexus, GitHub or "
    "the probe. Email drafts are never sent."
)

mcp = FastMCP("rollcall", instructions=_READ_ONLY_NOTE)


# --- store helpers --------------------------------------------------------------------


def db_path() -> Path:
    """Path of the SQLite store; read from ``ROLLCALL_DB`` at call time."""
    return Path(os.environ.get("ROLLCALL_DB", "").strip() or DEFAULT_DB)


def _open_store() -> Store | None:
    path = db_path()
    if not path.exists():
        return None
    return Store(path)


def _missing_db_error() -> dict[str, Any]:
    return {
        "error": "Rollcall database not found",
        "db": str(db_path()),
        "hint": "Run `python -m rollcall run --db <path>` first or set ROLLCALL_DB.",
    }


def _run_created_at(path: Path, run_id: str) -> str | None:
    """Read the optional ``created_at`` column of a run (read-only connection)."""
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            row = conn.execute(
                "SELECT created_at FROM runs WHERE run_id = ?", (run_id,)
            ).fetchone()
        finally:
            conn.close()
    except sqlite3.Error:
        return None
    return row[0] if row and row[0] else None


def _latest_run(store: Store) -> dict[str, Any] | None:
    runs = store.list_runs()
    return runs[-1] if runs else None


def _find_run(store: Store, run_id: str) -> dict[str, Any] | None:
    for data in store.list_runs():
        if data.get("run_id") == run_id:
            return data
    return None


def _client_names(store: Store, run_data: dict[str, Any] | None) -> dict[str, str]:
    names: dict[str, str] = {}
    if run_data:
        for rollup in run_data.get("rollups") or []:
            client_id = rollup.get("client_id")
            name = rollup.get("client_name")
            if client_id and name:
                names[client_id] = name
    return names


def _dedupe_verdicts(verdicts: list[Verdict]) -> list[Verdict]:
    """Keep the newest stored row per (client, product, advisory)."""
    latest: dict[tuple[str, str, str], Verdict] = {}
    for verdict in verdicts:
        latest[(verdict.client_id, verdict.product, verdict.ghsa_id)] = verdict
    return list(latest.values())


def _dedupe_facts(facts: list[StackFact]) -> dict[tuple[str, str], StackFact]:
    latest: dict[tuple[str, str], StackFact] = {}
    for fact in facts:
        latest[(fact.client_id, fact.product)] = fact
    return latest


def _worst(values: list[str], rank: dict[str, int]) -> str | None:
    known = [value for value in values if value in rank]
    if not known:
        return None
    return min(known, key=lambda value: rank[value])


def _client_worst(verdicts: list[Verdict], facts: list[StackFact], client_id: str) -> tuple[str, str]:
    rows = [verdict for verdict in verdicts if verdict.client_id == client_id]
    status = _worst([row.status for row in rows], _STATUS_RANK) or "NOT_AFFECTED"
    if not rows:
        verified = [fact for fact in facts.values() if fact.client_id == client_id and fact.verified]
        status = "CHECK_VERSION" if verified else "NOT_AFFECTED"
    affected = [row.exploitability for row in rows if row.status == "AFFECTED"]
    exploitability = _worst(affected, _EXPLOITABILITY_RANK) or "UNKNOWN"
    return status, exploitability


# --- tools ----------------------------------------------------------------------------


@mcp.tool(
    description=(
        "Summarise a Rollcall run (the latest run, or the given run_id): when it ran, clients by "
        "status, advisories count, LLM calls, cost, models used and whether advisories were stale. "
        + _READ_ONLY_NOTE
    )
)
def run_summary(run_id: str | None = None) -> dict[str, Any]:
    store = _open_store()
    if store is None:
        return _missing_db_error()
    try:
        data = _find_run(store, run_id) if run_id else _latest_run(store)
        if data is None:
            available = [run.get("run_id") for run in store.list_runs()]
            if run_id:
                return {"error": f"run {run_id!r} not found", "available_runs": available}
            return {"error": "no runs in the Rollcall store", "db": str(db_path())}
        actual_id = data.get("run_id")
        when = _run_created_at(db_path(), actual_id) if actual_id else None
        if when is None and actual_id:
            call_times = [call.created_at.isoformat() for call in store.list_calls(run_id=actual_id)]
            when = max(call_times) if call_times else None
        return {
            "run_id": actual_id,
            "when": when,
            "clients_by_status": data.get("clients_by_status") or {},
            "clients_affected": data.get("clients_affected"),
            "advisories": len(store.list_advisories()),
            "verdicts": data.get("verdicts"),
            "calls": data.get("calls"),
            "cost_usd": data.get("total_cost_usd"),
            "models_used": data.get("models_used") or {},
            "stale": bool(data.get("stale")),
        }
    finally:
        store.close()


@mcp.tool(
    description=(
        "Who is affected by one advisory (GHSA id such as GHSA-hgrm-32rp-xj83): every client with a "
        "verdict for it, with product, version, status, exploitability, fixed_in and top 2 reasons. "
        + _READ_ONLY_NOTE
    )
)
def who_is_affected(ghsa_id: str) -> dict[str, Any]:
    store = _open_store()
    if store is None:
        return _missing_db_error()
    try:
        advisory = store.get_advisory(ghsa_id)
        if advisory is None:
            return {"error": f"advisory {ghsa_id!r} not found", "ghsa_id": ghsa_id}
        verdicts = _dedupe_verdicts(store.list_verdicts())
        names = _client_names(store, _latest_run(store))
        clients = []
        for verdict in verdicts:
            if verdict.ghsa_id != ghsa_id:
                continue
            clients.append(
                {
                    "client": verdict.client_id,
                    "client_name": names.get(verdict.client_id),
                    "product": verdict.product,
                    "version": verdict.version,
                    "status": verdict.status,
                    "exploitability": verdict.exploitability,
                    "fixed_in": verdict.fixed_in,
                    "reasons": verdict.reasons[:2],
                }
            )
        clients.sort(key=lambda item: (_STATUS_RANK.get(item["status"], 9), item["client"]))
        return {
            "ghsa_id": ghsa_id,
            "product": advisory.product,
            "severity": advisory.severity,
            "summary": advisory.summary,
            "clients": clients,
        }
    finally:
        store.close()


@mcp.tool(
    description=(
        "Status of one client (client id or case-insensitive name substring): worst status, products "
        "with version/hosting/fixed_in, reasons, evidence quotes, the draft client note if any, and "
        "sent=false (drafts are never sent). " + _READ_ONLY_NOTE
    )
)
def client_status(client: str) -> dict[str, Any]:
    store = _open_store()
    if store is None:
        return _missing_db_error()
    try:
        verdicts = _dedupe_verdicts(store.list_verdicts())
        facts = _dedupe_facts(store.list_facts())
        run_data = _latest_run(store)
        names = _client_names(store, run_data)
        client_ids = sorted(
            set(names)
            | {verdict.client_id for verdict in verdicts}
            | {fact.client_id for fact in facts.values()}
        )
        query = client.strip()
        if not query:
            return {"error": "client query is empty"}
        matches = [cid for cid in client_ids if cid.lower() == query.lower()]
        if not matches:
            needle = query.lower()
            matches = [
                cid for cid in client_ids if needle in (names.get(cid) or "").lower()
            ]
        if not matches:
            return {"error": f"no client matches {client!r}", "available_clients": client_ids[:20]}
        if len(matches) > 1:
            return {
                "error": f"{client!r} matches several clients; use a client id",
                "matches": [{"client_id": cid, "client_name": names.get(cid)} for cid in matches],
            }
        client_id = matches[0]

        rollup_by_product: dict[str, dict[str, Any]] = {}
        if run_data:
            for rollup in run_data.get("rollups") or []:
                if rollup.get("client_id") != client_id:
                    continue
                for product_rollup in rollup.get("products") or []:
                    rollup_by_product[product_rollup.get("product")] = product_rollup

        client_verdicts = [verdict for verdict in verdicts if verdict.client_id == client_id]
        products_by_key: dict[str, dict[str, Any]] = {}
        for product_rollup in rollup_by_product.values():
            product = product_rollup.get("product")
            products_by_key[product] = {
                "product": product,
                "status": product_rollup.get("status"),
                "version": product_rollup.get("version"),
                "hosting": product_rollup.get("hosting"),
                "host_label": product_rollup.get("host_label"),
                "fixed_in": product_rollup.get("fixed_in"),
                "exploitability": product_rollup.get("exploitability"),
                "affecting_advisories": product_rollup.get("affecting_advisories") or [],
                "reasons": product_rollup.get("reasons") or [],
            }

        # Fill any product that only exists in verdicts/facts (e.g. no rollup stored).
        for fact in facts.values():
            if fact.client_id != client_id or not fact.verified:
                continue
            products_by_key.setdefault(
                fact.product,
                {
                    "product": fact.product,
                    "status": "NOT_AFFECTED",
                    "version": fact.version,
                    "hosting": fact.hosting,
                    "host_label": fact.host_label,
                    "fixed_in": None,
                    "exploitability": "UNKNOWN",
                    "affecting_advisories": [],
                    "reasons": [],
                },
            )
        for verdict in client_verdicts:
            entry = products_by_key.setdefault(
                verdict.product,
                {
                    "product": verdict.product,
                    "status": verdict.status,
                    "version": verdict.version,
                    "hosting": "unknown",
                    "host_label": None,
                    "fixed_in": verdict.fixed_in,
                    "exploitability": verdict.exploitability,
                    "affecting_advisories": [],
                    "reasons": [],
                },
            )
            if not entry["reasons"]:
                entry["reasons"] = verdict.reasons[:3]
            if entry["fixed_in"] is None and verdict.status == "AFFECTED":
                entry["fixed_in"] = verdict.fixed_in
            if verdict.status == "AFFECTED" and verdict.ghsa_id not in entry["affecting_advisories"]:
                entry["affecting_advisories"].append(verdict.ghsa_id)
            if entry["version"] is None and verdict.version is not None:
                entry["version"] = verdict.version

        products = sorted(
            products_by_key.values(),
            key=lambda item: (_STATUS_RANK.get(item["status"], 9), item["product"]),
        )
        worst_status, worst_exploitability = _client_worst(client_verdicts, list(facts.values()), client_id)
        if products:
            ranked_status = _worst([item["status"] for item in products], _STATUS_RANK)
            if ranked_status is not None:
                worst_status = ranked_status

        evidence = []
        for fact in facts.values():
            if fact.client_id != client_id or not fact.verified:
                continue
            for item in fact.evidence:
                evidence.append(
                    {"product": fact.product, "doc_id": item.doc_id, "quote": item.quote}
                )

        drafts = store.list_emails(client_id=client_id)
        draft = None
        if drafts:
            note = drafts[0]
            draft = {
                "subject": note.subject,
                "body": note.body,
                "checked": note.checked,
                "problems": note.problems,
            }

        return {
            "client_id": client_id,
            "client_name": names.get(client_id),
            "worst_status": worst_status,
            "worst_exploitability": worst_exploitability,
            "products": products,
            "evidence": evidence,
            "draft": draft,
            "sent": False,
        }
    finally:
        store.close()


@mcp.tool(
    description=(
        "List clients with their worst status and worst exploitability, optionally filtered by "
        "status (AFFECTED, CHECK_VERSION, VENDOR_MANAGED, NOT_AFFECTED). " + _READ_ONLY_NOTE
    )
)
def list_clients(status: str | None = None, limit: int = 50) -> dict[str, Any]:
    store = _open_store()
    if store is None:
        return _missing_db_error()
    try:
        verdicts = _dedupe_verdicts(store.list_verdicts())
        facts = _dedupe_facts(store.list_facts())
        run_data = _latest_run(store)
        names = _client_names(store, run_data)

        rollup_by_client: dict[str, dict[str, Any]] = {}
        if run_data:
            for rollup in run_data.get("rollups") or []:
                if rollup.get("client_id"):
                    rollup_by_client[rollup["client_id"]] = rollup

        client_ids = sorted(
            set(names)
            | set(rollup_by_client)
            | {verdict.client_id for verdict in verdicts}
            | {fact.client_id for fact in facts.values()}
        )
        wanted = status.strip().upper() if status else None
        rows = []
        for client_id in client_ids:
            rollup = rollup_by_client.get(client_id)
            if rollup is not None:
                client_status_value = rollup.get("status") or "NOT_AFFECTED"
                exploitabilities = [
                    product.get("exploitability")
                    for product in rollup.get("products") or []
                    if product.get("exploitability") in _EXPLOITABILITY_RANK
                ]
                exploitability = _worst(exploitabilities, _EXPLOITABILITY_RANK) or "UNKNOWN"
                name = rollup.get("client_name") or names.get(client_id)
            else:
                client_status_value, exploitability = _client_worst(
                    verdicts, list(facts.values()), client_id
                )
                name = names.get(client_id)
            if wanted and client_status_value != wanted:
                continue
            rows.append(
                {
                    "client": client_id,
                    "client_name": name,
                    "status": client_status_value,
                    "exploitability": exploitability,
                }
            )
        rows.sort(key=lambda item: (_STATUS_RANK.get(item["status"], 9), item["client"]))
        max_rows = max(0, min(int(limit), 500))
        return {"total": len(rows), "clients": rows[:max_rows]}
    finally:
        store.close()


def main() -> int:
    """Start the stdio MCP server."""
    mcp.run(transport="stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
