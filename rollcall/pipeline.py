"""Async run orchestration with progress events.

``run(cfg, emit)`` executes the whole Rollcall run in order:

1. load the agency's clients;
2. fetch advisories (snapshot or live, since ``cfg.since``);
3. extract the stack for every client concurrently (one Nexus call each);
4. read conditions for advisories of products that appear in at least one verified fact;
5. decide verdicts for every (verified fact x advisory of that product);
6. probe CHECK_VERSION rows whose host is on the allow-list, update the fact and re-decide;
7. draft client emails for clients with at least one AFFECTED or CHECK_VERSION verdict;
8. summarise, persist and emit ``{"type": "done", "summary": ...}``.

An error in one client, advisory, probe or email emits ``{"type": "error", "where", "message"}``
and never stops the run.
"""

from __future__ import annotations

import asyncio
import inspect
import time
import uuid
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import date
from typing import Any, Callable

import httpx

from .advisories import FeedResult, get_advisories
from .agency import load_agency
from .catalog import PRODUCTS
from .conditions import get_conditions
from .emails import draft_email
from .extract import default_end_user_id, extract_client
from .models import (
    Advisory,
    CallRecord,
    Client,
    Conditions,
    StackFact,
    Verdict,
)
from .nexus import FakeNexus, NexusClient
from .probe import ProbeNotAllowed, ProbeResult, load_allowlist, probe_n8n
from .store import Store
from .verdict import decide

DEFAULT_SINCE = date(2026, 11, 1)
STATUSES = ("AFFECTED", "CHECK_VERSION", "NOT_AFFECTED", "VENDOR_MANAGED")


@dataclass
class RunConfig:
    agency_dir: str | Path = "data/agency"
    products: list[str] | None = field(default_factory=lambda: list(PRODUCTS.keys()))
    since: date | None = DEFAULT_SINCE
    advisories_mode: str = "snapshot"  # "snapshot" | "live"
    allowlist_path: str | Path = "demo/probe-targets.json"
    concurrency: int = 8
    nexus: NexusClient | FakeNexus | None = None
    store: Store | None = None
    run_id: str | None = None
    # Optional overrides (mainly for tests).
    snapshot_dir: str | Path = "data/advisories-snapshot"
    cache_dir: str | Path = "data/cache"
    probe_client: httpx.AsyncClient | None = None

    def __post_init__(self) -> None:
        if self.products is None:
            self.products = list(PRODUCTS.keys())


@dataclass
class RunSummary:
    run_id: str
    status_counts: dict[str, int]
    clients_affected: int
    calls: int
    total_cost_usd: float
    models_used: dict[str, int]
    wall_seconds: float
    stale: bool
    rejected_facts: int
    facts: int = 0
    verdicts: int = 0
    emails: int = 0
    errors: int = 0


Emit = Callable[[dict], Any]


async def _emit(emit: Emit, event: dict) -> None:
    result = emit(event)
    if inspect.isawaitable(result):
        await result


def _end_user_id(client_id: str) -> str:
    """Opaque Nexus end-user id for a client (never a client name)."""
    return default_end_user_id(client_id)


async def _call_previous(previous: Any, record: CallRecord) -> None:
    if previous is None:
        return
    result = previous(record)
    if inspect.isawaitable(result):
        await result


async def run(cfg: RunConfig, emit: Emit) -> RunSummary:
    """Run the full pipeline for ``cfg`` and return the run summary."""
    started = time.monotonic()
    run_id = cfg.run_id or uuid.uuid4().hex[:12]
    nexus = cfg.nexus
    if nexus is None:
        nexus = NexusClient.from_env(run_id=run_id)
    store = cfg.store
    if store is None:
        store = Store(":memory:")

    sem = asyncio.Semaphore(max(1, int(cfg.concurrency)))
    call_records: list[CallRecord] = []
    error_count = 0
    feed: FeedResult = FeedResult()
    facts: list[StackFact] = []
    verdicts: list[Verdict] = []
    email_drafts: list[Any] = []

    async def emit_error(where: str, message: str) -> None:
        nonlocal error_count
        error_count += 1
        await _emit(emit, {"type": "error", "where": where, "message": message})

    # Hook every Nexus call so CallRecords are persisted and emitted as "call" events.
    previous_on_call = getattr(nexus, "on_call", None)

    async def on_call(record: CallRecord) -> None:
        call_records.append(record)
        try:
            store.save_call(record)
        except Exception as exc:  # pragma: no cover - persistence must not break the run
            await emit_error("store:call", str(exc))
        await _emit(emit, {"type": "call", "call": record.model_dump(mode="json")})
        await _call_previous(previous_on_call, record)

    try:
        setattr(nexus, "on_call", on_call)

        # 1. Load the agency.
        try:
            clients: list[Client] = load_agency(cfg.agency_dir)
        except Exception as exc:
            clients = []
            await emit_error("agency", str(exc))

        # 2. Fetch advisories.
        feed: FeedResult = get_advisories(
            cfg.products or list(PRODUCTS.keys()),
            since=cfg.since,
            mode=cfg.advisories_mode,
            cache_dir=cfg.cache_dir,
            snapshot_dir=cfg.snapshot_dir,
        )
        for advisory in feed.advisories:
            store.save_advisory(advisory)
        await _emit(
            emit,
            {
                "type": "advisories",
                "count": len(feed.advisories),
                "stale": feed.stale,
                "source": dict(feed.sources),
                "errors": list(feed.errors),
            },
        )
        for message in feed.errors:
            await emit_error("advisories", message)

        advisories: list[Advisory] = list(feed.advisories)
        adv_by_product: dict[str, list[Advisory]] = defaultdict(list)
        adv_by_id: dict[str, Advisory] = {}
        for advisory in advisories:
            adv_by_product[advisory.product].append(advisory)
            adv_by_id[advisory.ghsa_id] = advisory

        # 3. Extract every client concurrently.
        async def extract_one(client: Client) -> list[StackFact]:
            async with sem:
                try:
                    client_facts = await extract_client(
                        client,
                        nexus,
                        run_id=run_id,
                        end_user_id=_end_user_id(client.client_id),
                    )
                except Exception as exc:
                    await emit_error(f"extract:{client.client_id}", str(exc))
                    return []
            for fact in client_facts:
                store.save_fact(fact)
                await _emit(
                    emit,
                    {
                        "type": "fact",
                        "client_id": fact.client_id,
                        "product": fact.product,
                        "fact": fact.model_dump(mode="json"),
                    },
                )
            return client_facts

        extracted = await asyncio.gather(*(extract_one(client) for client in clients))
        facts: list[StackFact] = [fact for group in extracted for fact in group]
        fact_by_key: dict[tuple[str, str], StackFact] = {
            (fact.client_id, fact.product): fact for fact in facts if fact.verified
        }

        # 4. Conditions for advisories of products with at least one verified fact.
        verified_products = {fact.product for fact in facts if fact.verified}
        relevant_advisories = [a for a in advisories if a.product in verified_products]

        async def conditions_one(advisory: Advisory) -> Conditions | None:
            async with sem:
                try:
                    conditions = await get_conditions(
                        advisory, nexus, store=store, run_id=run_id
                    )
                except Exception as exc:
                    await emit_error(f"conditions:{advisory.ghsa_id}", str(exc))
                    return None
            await _emit(
                emit,
                {
                    "type": "condition",
                    "ghsa_id": advisory.ghsa_id,
                    "condition": conditions.model_dump(mode="json"),
                },
            )
            return conditions

        cond_results = await asyncio.gather(*(conditions_one(a) for a in relevant_advisories))
        conditions_by_id: dict[str, Conditions] = {
            cond.ghsa_id: cond for cond in cond_results if cond is not None
        }

        # 5. Verdicts for every (verified fact x advisory of that product).
        verdicts: list[Verdict] = []

        async def record_verdict(verdict: Verdict) -> None:
            store.save_verdict(verdict)
            await _emit(
                emit, {"type": "verdict", "verdict": verdict.model_dump(mode="json")}
            )

        for fact in facts:
            if not fact.verified:
                continue
            for advisory in adv_by_product.get(fact.product, []):
                verdict = decide(fact, advisory, conditions_by_id.get(advisory.ghsa_id))
                verdicts.append(verdict)
                await record_verdict(verdict)

        # 6. Probe CHECK_VERSION rows whose host is on the allow-list (once per host).
        try:
            allowlist = load_allowlist(cfg.allowlist_path)
        except Exception as exc:
            allowlist = {}
            await emit_error("probe:allowlist", str(exc))

        hosts_to_probe: list[str] = []
        for verdict in verdicts:
            if verdict.status != "CHECK_VERSION":
                continue
            fact = fact_by_key.get((verdict.client_id, verdict.product))
            if fact is None or not fact.host_label:
                continue
            host = fact.host_label
            if host in allowlist and host not in hosts_to_probe:
                hosts_to_probe.append(host)

        probe_results: dict[str, ProbeResult] = {}

        async def probe_one(host: str) -> None:
            async with sem:
                try:
                    result = await probe_n8n(host, allowlist, client=cfg.probe_client)
                except ProbeNotAllowed as exc:
                    await emit_error(f"probe:{host}", str(exc))
                    return
                except Exception as exc:
                    await emit_error(f"probe:{host}", str(exc))
                    return
            probe_results[host] = result
            await _emit(
                emit, {"type": "probe", "host": host, "probe": result.model_dump(mode="json")}
            )

        await asyncio.gather(*(probe_one(host) for host in hosts_to_probe))

        saved_probe_facts: set[int] = set()
        for index, verdict in enumerate(verdicts):
            if verdict.status != "CHECK_VERSION":
                continue
            fact = fact_by_key.get((verdict.client_id, verdict.product))
            if fact is None or not fact.host_label:
                continue
            result = probe_results.get(fact.host_label)
            if result is None:
                continue
            advisory = adv_by_id.get(verdict.ghsa_id)
            if advisory is None:
                continue

            changed = False
            if result.version is not None:
                fact.version = result.version
                fact.version_kind = "exact"
                changed = True
            if result.owner_setup_pending is not None:
                fact.exposure.owner_setup_pending = result.owner_setup_pending
                changed = True
            if changed and id(fact) not in saved_probe_facts:
                store.save_fact(fact)
                saved_probe_facts.add(id(fact))

            updated = decide(fact, advisory, conditions_by_id.get(verdict.ghsa_id))
            if result.version is not None:
                updated.probe = result.model_dump(mode="json")
                updated.reasons = [
                    f"version {result.version} from live probe via {result.method}"
                ] + [r for r in updated.reasons if not r.startswith("version ")]
            elif result.owner_setup_pending is not None:
                updated.probe = result.model_dump(mode="json")
            verdicts[index] = updated
            await record_verdict(updated)

        # 7. Emails for clients with at least one AFFECTED or CHECK_VERSION verdict.
        actionable = [v for v in verdicts if v.status in ("AFFECTED", "CHECK_VERSION")]
        by_client: dict[str, list[Verdict]] = defaultdict(list)
        for verdict in actionable:
            by_client[verdict.client_id].append(verdict)
        client_by_id = {client.client_id: client for client in clients}
        facts_by_client: dict[str, list[StackFact]] = defaultdict(list)
        for fact in facts:
            if fact.verified:
                facts_by_client[fact.client_id].append(fact)

        email_drafts = []

        async def email_one(client_id: str) -> None:
            client = client_by_id.get(client_id)
            if client is None:
                return
            rows = by_client[client_id]
            client_advisories = [
                adv_by_id[row.ghsa_id] for row in rows if row.ghsa_id in adv_by_id
            ]
            async with sem:
                try:
                    draft = await draft_email(
                        client,
                        rows,
                        facts_by_client.get(client_id, []),
                        client_advisories,
                        nexus,
                        run_id=run_id,
                        end_user_id=_end_user_id(client_id),
                    )
                except Exception as exc:
                    await emit_error(f"email:{client_id}", str(exc))
                    return
            store.save_email(draft)
            email_drafts.append(draft)
            await _emit(
                emit,
                {
                    "type": "email",
                    "client_id": client_id,
                    "email": draft.model_dump(mode="json"),
                },
            )

        await asyncio.gather(*(email_one(client_id) for client_id in by_client))
    finally:
        try:
            setattr(nexus, "on_call", previous_on_call)
        except Exception:  # pragma: no cover
            pass

    # 8. Summary.
    status_counts = {status: 0 for status in STATUSES}
    for verdict in verdicts:
        status_counts[verdict.status] = status_counts.get(verdict.status, 0) + 1
    clients_affected = len({v.client_id for v in verdicts if v.status == "AFFECTED"})
    models_used = Counter(
        record.served_model for record in call_records if record.served_model
    )
    total_cost = round(sum(record.cost_usd for record in call_records), 8)
    rejected_facts = sum(1 for fact in facts if not fact.verified)

    summary = RunSummary(
        run_id=run_id,
        status_counts=status_counts,
        clients_affected=clients_affected,
        calls=len(call_records),
        total_cost_usd=total_cost,
        models_used=dict(models_used),
        wall_seconds=round(time.monotonic() - started, 3),
        stale=feed.stale,
        rejected_facts=rejected_facts,
        facts=len(facts),
        verdicts=len(verdicts),
        emails=len(email_drafts),
        errors=error_count,
    )
    store.save_run(run_id, asdict(summary))
    await _emit(emit, {"type": "done", "summary": asdict(summary)})
    return summary
