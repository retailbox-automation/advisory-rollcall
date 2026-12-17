"""FastAPI app: start a run, stream its events over SSE, replay a recorded run, serve the page.

Run with ``uv run python -m uvicorn rollcall.app:create_app --factory``.

Events emitted by ``pipeline.run`` are stored per run in memory with an added ``t`` (seconds since
run start) and ``seq`` (0-based index). Live runs also append every event to
``<runs_dir>/<run_id>.jsonl`` so the run can be replayed later without an API key.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
import uuid
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any, AsyncIterator, Literal

from fastapi import Body, FastAPI, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import pipeline
from .pipeline import RunConfig
from .store import Store

STATIC_DIR = Path(__file__).resolve().parent / "static"
HEARTBEAT_SECONDS = 15.0


def _env_path(name: str, default: str) -> Path:
    return Path(os.environ.get(name, "").strip() or default)


def _env_date(name: str, default: str) -> date:
    raw = os.environ.get(name, "").strip() or default
    return date.fromisoformat(raw)


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    return float(raw) if raw else default


@dataclass
class AppSettings:
    agency_dir: Path = Path("data/agency")
    db: Path = Path("data/runs/rollcall.sqlite")
    allowlist: Path = Path("demo/probe-targets.json")
    advisories_mode: str = "snapshot"
    since: date = date(2026, 11, 1)
    replay: Path | None = None
    replay_speed: float = 1.0
    runs_dir: Path = Path("data/runs")
    # Test hooks (not read from the environment).
    nexus: Any = None

    @classmethod
    def from_env(cls) -> "AppSettings":
        replay_raw = os.environ.get("ROLLCALL_REPLAY", "").strip()
        mode = os.environ.get("ROLLCALL_ADVISORIES_MODE", "").strip() or "snapshot"
        return cls(
            agency_dir=_env_path("ROLLCALL_AGENCY_DIR", "data/agency"),
            db=_env_path("ROLLCALL_DB", "data/runs/rollcall.sqlite"),
            allowlist=_env_path("ROLLCALL_ALLOWLIST", "demo/probe-targets.json"),
            advisories_mode=mode,
            since=_env_date("ROLLCALL_SINCE", "2026-11-01"),
            replay=Path(replay_raw) if replay_raw else None,
            replay_speed=_env_float("ROLLCALL_REPLAY_SPEED", 1.0),
            runs_dir=_env_path("ROLLCALL_RUNS_DIR", "data/runs"),
        )

    @property
    def mode(self) -> str:
        return "replay" if self.replay else "live"


def _key_configured() -> bool:
    if os.environ.get("FIREWORKS_API_KEY", "").strip():
        return True
    key_file = os.environ.get("ROLLCALL_FIREWORKS_KEY_FILE", "").strip()
    if key_file:
        try:
            return bool(Path(key_file).read_text(encoding="utf-8").strip())
        except OSError:
            return False
    return False


class RunRequest(BaseModel):
    since: date | None = None
    advisories_mode: Literal["snapshot", "live"] | None = None


def _advisory_summary(advisory: dict) -> dict:
    return {
        "id": advisory.get("ghsa_id") or advisory.get("id"),
        "ghsa_id": advisory.get("ghsa_id") or advisory.get("id"),
        "product": advisory.get("product"),
        "severity": advisory.get("severity"),
        "published": advisory.get("published_at") or advisory.get("published"),
        "summary": advisory.get("summary"),
    }


class RunState:
    """In-memory state for one run: event log, SSE notification, accumulated view."""

    def __init__(self, run_id: str, mode: str, started_wall: float | None = None) -> None:
        self.run_id = run_id
        self.mode = mode
        self.status = "running"
        self.finished = False
        self.started_mono = time.monotonic()
        self.started_wall = started_wall if started_wall is not None else time.time()
        self.events: list[dict] = []
        self.condition = asyncio.Condition()
        self.task: asyncio.Task | None = None
        self.recording_path: Path | None = None

        # Accumulated state for GET /api/runs/{run_id}.
        self.clients: list[dict] = []
        self.facts: list[dict] = []
        self.advisories: list[dict] = []
        self.conditions: list[dict] = []
        self.verdicts: dict[tuple[str, str, str], dict] = {}
        self.rollups: list[dict] = []
        self.emails: list[dict] = []
        self.errors: list[dict] = []
        self.calls: list[dict] = []
        self.summary: dict | None = None

    async def publish(self, event: dict, *, record: bool = True) -> dict:
        ev = dict(event)
        ev["t"] = round(time.monotonic() - self.started_mono, 3)
        ev["seq"] = len(self.events)
        self.events.append(ev)
        self._accumulate(ev)
        if record and self.recording_path is not None:
            self._record(ev)
        if ev.get("type") == "done":
            self.summary = ev.get("summary")
            self.finished = True
            self.status = "done"
        async with self.condition:
            self.condition.notify_all()
        return ev

    def finish(self) -> None:
        self.finished = True
        if self.status == "running":
            self.status = "done"

    def _record(self, ev: dict) -> None:
        try:
            with self.recording_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(ev) + "\n")
        except OSError:
            pass  # recording must never break a run

    def _accumulate(self, ev: dict) -> None:
        kind = ev.get("type")
        if kind == "agency":
            if isinstance(ev.get("clients"), list):
                self.clients = [c for c in ev["clients"] if isinstance(c, dict)]
        elif kind == "advisories":
            if isinstance(ev.get("advisories"), list):
                self.advisories = [_advisory_summary(a) for a in ev["advisories"]]
        elif kind == "fact":
            if isinstance(ev.get("fact"), dict):
                self.facts.append(ev["fact"])
        elif kind == "condition":
            if isinstance(ev.get("condition"), dict):
                self.conditions.append(ev["condition"])
        elif kind == "verdict":
            verdict = ev.get("verdict")
            if isinstance(verdict, dict):
                key = (
                    str(verdict.get("client_id")),
                    str(verdict.get("product")),
                    str(verdict.get("ghsa_id")),
                )
                self.verdicts[key] = verdict
        elif kind == "rollup":
            rollup = ev.get("rollup")
            if not isinstance(rollup, dict):
                rollup = {k: v for k, v in ev.items() if k not in ("type", "t", "seq")}
            client_id = rollup.get("client_id")
            if client_id is not None:
                self.rollups = [r for r in self.rollups if r.get("client_id") != client_id]
            self.rollups.append(rollup)
        elif kind == "email":
            if isinstance(ev.get("email"), dict):
                self.emails.append(ev["email"])
        elif kind == "call":
            if isinstance(ev.get("call"), dict):
                self.calls.append(ev["call"])
        elif kind == "error":
            self.errors.append({"where": ev.get("where"), "message": ev.get("message")})
        # Unknown event types are kept in self.events and streamed as-is.

    def snapshot(self) -> dict:
        verdict_counts: dict[str, int] = {}
        for verdict in self.verdicts.values():
            status = str(verdict.get("status", "UNKNOWN"))
            verdict_counts[status] = verdict_counts.get(status, 0) + 1
        models: dict[str, int] = {}
        for call in self.calls:
            model = call.get("served_model")
            if model:
                models[model] = models.get(model, 0) + 1
        cost = round(sum(float(call.get("cost_usd") or 0.0) for call in self.calls), 8)
        return {
            "run_id": self.run_id,
            "mode": self.mode,
            "status": self.status,
            "elapsed_s": round(time.monotonic() - self.started_mono, 3),
            "clients": self.clients,
            "facts": self.facts,
            "advisories": self.advisories,
            "conditions": self.conditions,
            "verdict_counts": verdict_counts,
            "rollups": self.rollups,
            "emails": self.emails,
            "calls": {"count": len(self.calls), "cost_usd": cost, "models": models},
            "errors": self.errors,
            "summary": self.summary,
        }


def _enrich_advisories(event: dict, store: Store | None) -> dict:
    """Attach advisory details (id, product, severity, published, summary) to the advisories event."""
    if store is None or isinstance(event.get("advisories"), list):
        return event
    try:
        advisories = store.list_advisories()
    except Exception:
        return event
    enriched = dict(event)
    enriched["advisories"] = [
        {
            "ghsa_id": a.ghsa_id,
            "product": a.product,
            "severity": a.severity,
            "published_at": a.published_at.isoformat(),
            "summary": a.summary,
        }
        for a in advisories
    ]
    return enriched


async def _run_live(state: RunState, settings: AppSettings, body: RunRequest) -> None:
    runs_dir = Path(settings.runs_dir)
    try:
        runs_dir.mkdir(parents=True, exist_ok=True)
        state.recording_path = runs_dir / f"{state.run_id}.jsonl"
    except OSError:
        state.recording_path = None

    store: Store | None = None
    try:
        db_path = str(settings.db)
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        store = Store(db_path)
    except Exception as exc:
        store = None
        await state.publish({"type": "error", "where": "store", "message": str(exc)})

    async def emit(event: dict) -> None:
        ev = dict(event)
        if ev.get("type") == "advisories":
            ev = _enrich_advisories(ev, store)
        await state.publish(ev)

    cfg = RunConfig(
        agency_dir=settings.agency_dir,
        since=body.since if body.since is not None else settings.since,
        advisories_mode=body.advisories_mode or settings.advisories_mode,
        allowlist_path=settings.allowlist,
        nexus=settings.nexus,
        store=store,
        run_id=state.run_id,
    )
    try:
        await pipeline.run(cfg, emit)
    except Exception as exc:
        await state.publish({"type": "error", "where": "run", "message": str(exc)})
        if not state.finished:
            await state.publish({"type": "done", "summary": None})
    finally:
        if not state.finished:
            await state.publish({"type": "done", "summary": None})
        state.finish()
        if store is not None:
            try:
                store.close()
            except Exception:
                pass


async def _run_replay(state: RunState, settings: AppSettings) -> None:
    path = Path(settings.replay) if settings.replay else None
    speed = max(0.0, float(settings.replay_speed))
    original: list[dict] = []
    try:
        assert path is not None
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(event, dict):
                original.append(event)
    except OSError as exc:
        await state.publish({"type": "error", "where": "replay", "message": str(exc)})
        await state.publish({"type": "done", "summary": None})
        state.finish()
        return

    saw_done = False
    for raw in original:
        original_t = float(raw.get("t") or 0.0)
        target = original_t * speed
        delay = target - (time.monotonic() - state.started_mono)
        if delay > 0 and speed > 0:
            await asyncio.sleep(delay)
        ev = dict(raw)
        ev["replayed"] = True
        ev.pop("t", None)
        ev.pop("seq", None)
        await state.publish(ev, record=False)
        if ev.get("type") == "done":
            saw_done = True
    if not saw_done:
        await state.publish({"type": "done", "summary": None, "replayed": True}, record=False)
    state.finish()


def create_app(settings: AppSettings | None = None) -> FastAPI:
    settings = settings or AppSettings.from_env()
    app = FastAPI(title="Rollcall")
    app.state.settings = settings
    app.state.runs: dict[str, RunState] = {}
    app.state.latest_run_id: str | None = None
    app.state.active_run_id: str | None = None

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    def _get_run(run_id: str) -> RunState:
        state = app.state.runs.get(run_id)
        if state is None:
            raise HTTPException(status_code=404, detail="run not found")
        return state

    @app.get("/")
    async def index() -> FileResponse:
        index_path = STATIC_DIR / "index.html"
        if not index_path.is_file():
            raise HTTPException(status_code=404, detail="index.html not found")
        return FileResponse(index_path, media_type="text/html")

    @app.get("/api/health")
    async def health() -> dict:
        return {"ok": True, "mode": settings.mode, "key_configured": _key_configured()}

    @app.post("/api/runs")
    async def start_run(body: RunRequest | None = Body(default=None)) -> dict:
        body = body or RunRequest()
        active_id = app.state.active_run_id
        if active_id is not None:
            active = app.state.runs.get(active_id)
            if active is not None and not active.finished:
                raise HTTPException(status_code=409, detail="a run is already in progress")

        mode = settings.mode
        if mode == "replay":
            if not settings.replay or not Path(settings.replay).is_file():
                raise HTTPException(status_code=400, detail="replay file not found")

        run_id = uuid.uuid4().hex[:12]
        state = RunState(run_id, mode)
        app.state.runs[run_id] = state
        app.state.latest_run_id = run_id
        app.state.active_run_id = run_id

        if mode == "replay":
            state.task = asyncio.create_task(_run_replay(state, settings))
        else:
            state.task = asyncio.create_task(_run_live(state, settings, body))
        return {"run_id": run_id, "mode": mode}

    @app.get("/api/runs/latest")
    async def latest_run() -> dict:
        run_id = app.state.latest_run_id
        if run_id is None or run_id not in app.state.runs:
            return {"run_id": None}
        return {"run_id": run_id}

    @app.get("/api/runs/{run_id}")
    async def run_state(run_id: str) -> dict:
        return _get_run(run_id).snapshot()

    @app.get("/api/runs/{run_id}/events")
    async def run_events(run_id: str) -> StreamingResponse:
        state = _get_run(run_id)

        async def event_stream() -> AsyncIterator[str]:
            index = 0
            while True:
                timed_out = False
                async with state.condition:
                    if index >= len(state.events) and not state.finished:
                        try:
                            await asyncio.wait_for(
                                state.condition.wait(), timeout=HEARTBEAT_SECONDS
                            )
                        except asyncio.TimeoutError:
                            timed_out = True
                    batch = state.events[index:]
                    finished = state.finished
                if timed_out and not batch:
                    yield ": heartbeat\n\n"
                    continue
                for ev in batch:
                    yield f"data: {json.dumps(ev)}\n\n"
                index += len(batch)
                if finished and index >= len(state.events):
                    break

        return StreamingResponse(
            event_stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    return app
