"""Tests for the FastAPI app: health, runs, SSE stream, state, replay, recording."""

import asyncio
import json

import pytest
from fastapi.testclient import TestClient

from rollcall import app as app_module
from rollcall.app import AppSettings, create_app
from rollcall.nexus import FakeNexus


def make_settings(tmp_path, **overrides) -> AppSettings:
    base = dict(
        agency_dir=tmp_path / "agency",
        db=tmp_path / "rollcall.sqlite",
        allowlist=tmp_path / "probe-targets.json",
        advisories_mode="snapshot",
        runs_dir=tmp_path / "runs",
    )
    base.update(overrides)
    return AppSettings(**base)


def parse_sse(text: str) -> list[dict]:
    events = []
    for line in text.splitlines():
        if line.startswith("data: "):
            events.append(json.loads(line[len("data: "):]))
    return events


def write_agency(root):
    agency = root / "agency"
    folder = agency / "c101_alder_bakery"
    folder.mkdir(parents=True)
    (folder / "2026-11-03_email.txt").write_text(
        "Alder Bakery's n8n runs on our Hetzner box.\n", encoding="utf-8"
    )
    return agency


def sample_events() -> list[dict]:
    return [
        {
            "type": "agency",
            "clients": [
                {"client_id": "c101", "name": "Alder Bakery", "docs": ["2026-11-03_email.txt"]}
            ],
        },
        {"type": "advisories", "count": 1, "stale": False, "source": {"n8n": "snapshot"}, "errors": []},
        {
            "type": "fact",
            "client_id": "c101",
            "product": "n8n",
            "fact": {
                "client_id": "c101",
                "product": "n8n",
                "version": "2.41.3",
                "version_kind": "exact",
                "hosting": "ours",
                "host_label": "our Hetzner box",
                "exposure": {"internet_exposed": True, "user_count": 3, "owner_setup_pending": None},
                "evidence": [{"doc_id": "2026-11-03_email.txt", "quote": "Alder Bakery's n8n runs on our Hetzner box."}],
                "verified": True,
                "rejected_reason": None,
                "served_model": "fake-model",
            },
        },
        {
            "type": "condition",
            "ghsa_id": "GHSA-aaaa-bbbb-cccc",
            "condition": {
                "ghsa_id": "GHSA-aaaa-bbbb-cccc",
                "requires_login": "yes",
                "min_role": "member",
                "requires_feature": None,
                "one_liner": "A logged-in member could overwrite files.",
                "quote": "Exploitation required a logged-in member account.",
                "verified": True,
                "served_model": "fake-model",
            },
        },
        {
            "type": "verdict",
            "verdict": {
                "client_id": "c101",
                "product": "n8n",
                "ghsa_id": "GHSA-aaaa-bbbb-cccc",
                "status": "AFFECTED",
                "exploitability": "MEDIUM",
                "version": "2.41.3",
                "fixed_in": "2.41.4",
                "reasons": ["version 2.41.3 is below 2.41.4"],
                "probe": None,
            },
        },
        {
            "type": "call",
            "call": {
                "call_id": "call-1",
                "run_id": "r",
                "purpose": "extract",
                "client_id": "c101",
                "ghsa_id": None,
                "served_model": "fake-model",
                "latency_ms": 10,
                "prompt_tokens": 100,
                "completion_tokens": 20,
                "cost_usd": 0.0012,
                "attempts": 1,
                "status": "ok",
                "error": None,
                "created_at": "2026-12-17T00:00:00Z",
            },
        },
        {"type": "rollup", "rollup": {"client_id": "c101", "statuses": {"AFFECTED": 1}}},
        {
            "type": "email",
            "client_id": "c101",
            "email": {
                "client_id": "c101",
                "subject": "A security update for your n8n setup",
                "body": "Hello,\n\nPlease update.\n",
                "checked": True,
                "problems": [],
                "served_model": "fake-model",
            },
        },
        {"type": "error", "where": "extract:c102", "message": "boom"},
        {"type": "custom_future_event", "payload": 42},
        {"type": "done", "summary": {"run_id": "r", "calls": 1}},
    ]


def install_fake_pipeline(monkeypatch, events, delay: float = 0.0):
    calls = []

    async def fake_run(cfg, emit):
        calls.append(cfg)
        if delay:
            await asyncio.sleep(delay)
        for event in events:
            result = emit(event)
            if asyncio.iscoroutine(result):
                await result
        return None

    monkeypatch.setattr(app_module.pipeline, "run", fake_run)
    return calls


def test_health(monkeypatch, tmp_path):
    monkeypatch.delenv("FIREWORKS_API_KEY", raising=False)
    monkeypatch.delenv("ROLLCALL_FIREWORKS_KEY_FILE", raising=False)
    client = TestClient(create_app(make_settings(tmp_path)))
    body = client.get("/api/health").json()
    assert body == {"ok": True, "mode": "live", "key_configured": False}

    monkeypatch.setenv("FIREWORKS_API_KEY", "secret-test-key-value")
    body = client.get("/api/health").json()
    assert body["key_configured"] is True
    assert "secret-test-key-value" not in json.dumps(body)

    replay_file = tmp_path / "events.jsonl"
    replay_file.write_text("", encoding="utf-8")
    client = TestClient(create_app(make_settings(tmp_path, replay=replay_file)))
    assert client.get("/api/health").json()["mode"] == "replay"


def test_index_and_latest_empty(tmp_path):
    client = TestClient(create_app(make_settings(tmp_path)))
    page = client.get("/")
    assert page.status_code == 200
    assert "Run roll call" in page.text
    assert "sample data — fictional agency" in page.text
    latest = client.get("/api/runs/latest")
    assert latest.status_code == 200
    assert latest.json() == {"run_id": None}
    assert client.get("/api/runs/nope").status_code == 404
    assert client.get("/api/runs/nope/events").status_code == 404


def test_run_streams_events_and_state(monkeypatch, tmp_path):
    install_fake_pipeline(monkeypatch, sample_events())
    client = TestClient(create_app(make_settings(tmp_path)))

    response = client.post("/api/runs", json={})
    assert response.status_code == 200
    info = response.json()
    assert info["mode"] == "live"
    run_id = info["run_id"]
    assert client.get("/api/runs/latest").json() == {"run_id": run_id}

    stream = client.get(f"/api/runs/{run_id}/events")
    assert stream.status_code == 200
    assert stream.headers["content-type"].startswith("text/event-stream")
    events = parse_sse(stream.text)
    assert [e["seq"] for e in events] == list(range(len(events)))
    assert all(isinstance(e["t"], (int, float)) for e in events)
    assert events[-1]["type"] == "done"
    # Unknown event types are passed through unchanged.
    assert any(e["type"] == "custom_future_event" and e["payload"] == 42 for e in events)

    # A second reader gets the full replay of the same run.
    again = parse_sse(client.get(f"/api/runs/{run_id}/events").text)
    assert [e["seq"] for e in again] == [e["seq"] for e in events]

    state = client.get(f"/api/runs/{run_id}").json()
    assert state["run_id"] == run_id
    assert state["mode"] == "live"
    assert state["status"] == "done"
    assert state["clients"] == [
        {"client_id": "c101", "name": "Alder Bakery", "docs": ["2026-11-03_email.txt"]}
    ]
    assert len(state["facts"]) == 1
    assert state["facts"][0]["served_model"] == "fake-model"
    assert state["conditions"][0]["ghsa_id"] == "GHSA-aaaa-bbbb-cccc"
    assert state["verdict_counts"] == {"AFFECTED": 1}
    assert state["rollups"] == [{"client_id": "c101", "statuses": {"AFFECTED": 1}}]
    assert state["emails"][0]["subject"] == "A security update for your n8n setup"
    assert state["calls"]["count"] == 1
    assert state["calls"]["cost_usd"] == pytest.approx(0.0012)
    assert state["calls"]["models"] == {"fake-model": 1}
    assert state["errors"] == [{"where": "extract:c102", "message": "boom"}]


def test_concurrent_run_returns_409(monkeypatch, tmp_path):
    install_fake_pipeline(monkeypatch, sample_events(), delay=0.4)
    with TestClient(create_app(make_settings(tmp_path))) as client:
        first = client.post("/api/runs", json={})
        assert first.status_code == 200
        second = client.post("/api/runs", json={})
        assert second.status_code == 409

        run_id = first.json()["run_id"]
        events = parse_sse(client.get(f"/api/runs/{run_id}/events").text)
        assert events[-1]["type"] == "done"

        # Once finished, a new run is allowed.
        third = client.post("/api/runs", json={})
        assert third.status_code == 200
        assert third.json()["run_id"] != run_id


def test_replay_mode(monkeypatch, tmp_path):
    replay_file = tmp_path / "recorded.jsonl"
    lines = []
    for index, event in enumerate(sample_events()):
        event = dict(event)
        event["t"] = index * 0.5
        event["seq"] = index
        lines.append(json.dumps(event))
    replay_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def fail_run(*args, **kwargs):  # pragma: no cover - must not be called in replay mode
        raise AssertionError("pipeline.run must not be called in replay mode")

    monkeypatch.setattr(app_module.pipeline, "run", fail_run)
    settings = make_settings(tmp_path, replay=replay_file, replay_speed=0.0)
    client = TestClient(create_app(settings))

    response = client.post("/api/runs", json={})
    assert response.status_code == 200
    info = response.json()
    assert info["mode"] == "replay"
    run_id = info["run_id"]

    events = parse_sse(client.get(f"/api/runs/{run_id}/events").text)
    assert len(events) == len(sample_events())
    assert all(e.get("replayed") is True for e in events)
    assert [e["seq"] for e in events] == list(range(len(events)))
    assert events[-1]["type"] == "done"

    state = client.get(f"/api/runs/{run_id}").json()
    assert state["mode"] == "replay"
    assert state["status"] == "done"
    assert state["verdict_counts"] == {"AFFECTED": 1}
    assert state["rollups"][0]["client_id"] == "c101"
    assert state["calls"]["count"] == 1

    # Replay does not write a recording file.
    assert not (tmp_path / "runs" / f"{run_id}.jsonl").exists()


def test_replay_missing_file_returns_400(tmp_path):
    settings = make_settings(tmp_path, replay=tmp_path / "missing.jsonl")
    client = TestClient(create_app(settings))
    assert client.post("/api/runs", json={}).status_code == 400


def test_live_fake_run_writes_recording(monkeypatch, tmp_path):
    agency = write_agency(tmp_path)
    allowlist = tmp_path / "probe-targets.json"
    allowlist.write_text("{}", encoding="utf-8")
    # Minimal FakeNexus script: extraction returns no facts, so no further calls are needed.
    nexus = FakeNexus({"extract": {"facts": []}})
    settings = make_settings(tmp_path, agency_dir=agency, allowlist=allowlist, nexus=nexus)
    client = TestClient(create_app(settings))

    info = client.post("/api/runs", json={"since": "2026-11-01", "advisories_mode": "snapshot"}).json()
    run_id = info["run_id"]
    events = parse_sse(client.get(f"/api/runs/{run_id}/events").text)
    types = [e["type"] for e in events]
    assert types[0] == "agency"
    assert types[1] == "advisories"
    assert types[-1] == "done"

    recorded = tmp_path / "runs" / f"{run_id}.jsonl"
    assert recorded.is_file()
    recorded_events = [json.loads(line) for line in recorded.read_text(encoding="utf-8").splitlines() if line]
    assert [e["type"] for e in recorded_events] == types
    assert all("t" in e and "seq" in e for e in recorded_events)
    assert "replayed" not in recorded_events[0]

    state = client.get(f"/api/runs/{run_id}").json()
    assert state["status"] == "done"
    assert state["calls"]["count"] >= 1
    assert state["calls"]["models"] == {"fake": state["calls"]["count"]}
    # Advisories from the snapshot are attached to the event and the state.
    assert state["clients"] == [
        {"client_id": "c101", "name": "Alder Bakery", "docs": ["2026-11-03_email.txt"]}
    ]
    advisories_event = next(e for e in events if e["type"] == "advisories")
    assert len(state["advisories"]) == len(advisories_event.get("advisories", []))
    assert state["advisories"]
    first_advisory = state["advisories"][0]
    assert set(first_advisory) >= {"id", "product", "severity", "published", "summary"}

    # The recorded file can be replayed as-is.
    replay_client = TestClient(create_app(make_settings(tmp_path, replay=recorded, replay_speed=0.0)))
    replay_info = replay_client.post("/api/runs", json={}).json()
    replay_events = parse_sse(replay_client.get(f"/api/runs/{replay_info['run_id']}/events").text)
    assert replay_events[-1]["type"] == "done"
    assert all(e["replayed"] is True for e in replay_events)
    replay_state = replay_client.get(f"/api/runs/{replay_info['run_id']}").json()
    assert len(replay_state["advisories"]) == len(state["advisories"])
