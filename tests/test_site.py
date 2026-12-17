"""Tests for the static replay build (scripts/build_site.py)."""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
BUILD_SCRIPT = ROOT / "scripts" / "build_site.py"


def _recording_event_count(recording: Path) -> int:
    return sum(1 for line in recording.read_text(encoding="utf-8").splitlines() if line.strip())


def _recording_type_count(recording: Path, event_type: str) -> int:
    import json

    count = 0
    for line in recording.read_text(encoding="utf-8").splitlines():
        if line.strip() and json.loads(line).get("type") == event_type:
            count += 1
    return count


def _load_build_module():
    spec = importlib.util.spec_from_file_location("build_site", BUILD_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def built_site(tmp_path: Path) -> Path:
    module = _load_build_module()
    return module.build_site(tmp_path / "site")


def test_index_contains_replay_script_before_app(built_site: Path) -> None:
    html = (built_site / "index.html").read_text(encoding="utf-8")
    replay_at = html.find("static-replay.js")
    app_at = html.find("app.js")
    assert replay_at != -1
    assert app_at != -1
    assert replay_at < app_at
    assert "Replay of a recorded live run · Dec 17, 2026 · no backend, no key" in html
    assert "replay of a recorded run" not in html
    assert 'id="replay-pill"' not in html


def test_index_has_no_absolute_static_references(built_site: Path) -> None:
    html = (built_site / "index.html").read_text(encoding="utf-8")
    assert '"/static/' not in html
    assert "/static/" not in html
    assert 'href="app.css"' in html
    assert 'src="icons.js"' in html
    assert 'src="static-replay.js"' in html
    assert 'src="app.js"' in html


def test_assets_and_recording_are_copied(built_site: Path) -> None:
    for name in ("index.html", "app.js", "app.css", "icons.js", "static-replay.js"):
        assert (built_site / name).is_file(), name
        assert (built_site / "static" / name).is_file(), f"static/{name}"
    recording = built_site / "replay" / "demo-run.jsonl"
    assert recording.is_file()
    assert recording.read_bytes() == (ROOT / "demo" / "replay" / "demo-run.jsonl").read_bytes()


def test_static_replay_js_has_valid_syntax(built_site: Path) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not available")
    for name in ("static-replay.js", "app.js"):
        script = built_site / name
        result = subprocess.run([node, "--check", str(script)], capture_output=True, text=True)
        assert result.returncode == 0, f"{name}: {result.stderr}"


HARNESS = r"""
import fs from "node:fs";
import vm from "node:vm";
const [scriptPath, recordingPath] = process.argv.slice(2);
const rec = fs.readFileSync(recordingPath, "utf8");
const ctx = {
  performance, setTimeout, clearTimeout, URLSearchParams, MessageEvent, Response, JSON, Math, Promise,
  fetch: async () => new Response(rec, { status: 200 }),
  EventSource: class { constructor() { throw new Error("original EventSource should not be used"); } },
};
ctx.window = ctx;
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(scriptPath, "utf8"), ctx);
const out = {};
out.health = await (await ctx.fetch("/api/health")).json();
out.latest = await (await ctx.fetch("/api/runs/latest")).json();
const started = await (await ctx.fetch("/api/runs", { method: "POST" })).json();
out.started = started;
const es = new ctx.EventSource("/api/runs/" + started.run_id + "/events?speed=0");
let count = 0;
let extra = 0;
let last = null;
es.onmessage = (m) => { count += 1; last = JSON.parse(m.data); };
es.addEventListener("message", () => { extra += 1; });
await new Promise((resolve) => setTimeout(resolve, 400));
out.count = count;
out.extra = extra;
out.last = last;
out.snapshot = await (await ctx.fetch("/api/runs/" + started.run_id)).json();
out.missing = (await ctx.fetch("/api/runs/nope")).status;
es.close();
out.closed = es.readyState;
console.log(JSON.stringify(out));
"""


def test_static_replay_js_replays_recording(built_site: Path) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not available")
    harness = built_site.parent / "harness.mjs"
    harness.write_text(HARNESS, encoding="utf-8")
    result = subprocess.run(
        [
            node,
            str(harness),
            str(built_site / "static-replay.js"),
            str(built_site / "replay" / "demo-run.jsonl"),
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    import json

    data = json.loads(result.stdout)
    assert data["health"] == {"ok": True, "mode": "replay", "key_configured": False}
    assert data["latest"] == {"run_id": None}
    assert data["started"]["mode"] == "replay"
    assert isinstance(data["started"]["run_id"], str) and data["started"]["run_id"]
    expected = _recording_event_count(built_site / "replay" / "demo-run.jsonl")
    assert data["count"] == expected
    assert data["extra"] == expected
    assert data["last"]["type"] == "done"
    assert data["last"]["replayed"] is True
    assert data["last"]["seq"] == expected - 1
    snap = data["snapshot"]
    assert snap["status"] == "done"
    assert snap["mode"] == "replay"
    assert len(snap["facts"]) == 70
    assert len(snap["rollups"]) == _recording_type_count(
        built_site / "replay" / "demo-run.jsonl", "rollup"
    )
    assert len(snap["emails"]) == 31
    assert snap["calls"]["count"] == _recording_type_count(
        built_site / "replay" / "demo-run.jsonl", "call"
    )
    assert data["missing"] == 404
    assert data["closed"] == 2


PAGE_SPEED_HARNESS = r"""
import fs from "node:fs";
import vm from "node:vm";
const [scriptPath, recordingPath] = process.argv.slice(2);
const rec = fs.readFileSync(recordingPath, "utf8");
const ctx = {
  performance, setTimeout, clearTimeout, URLSearchParams, MessageEvent, Response, JSON, Math, Promise,
  location: { search: "?speed=0" },
  fetch: async () => new Response(rec, { status: 200 }),
  EventSource: class { constructor() { throw new Error("original EventSource should not be used"); } },
};
ctx.window = ctx;
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(scriptPath, "utf8"), ctx);
const started = await (await ctx.fetch("/api/runs", { method: "POST" })).json();
const es = new ctx.EventSource("/api/runs/" + started.run_id + "/events");
let count = 0;
es.onmessage = () => { count += 1; };
await new Promise((resolve) => setTimeout(resolve, 150));
console.log(JSON.stringify({ count }));
es.close();
"""


def test_static_replay_js_speed_zero_from_page_url(built_site: Path) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not available")
    harness = built_site.parent / "speed-harness.mjs"
    harness.write_text(PAGE_SPEED_HARNESS, encoding="utf-8")
    result = subprocess.run(
        [
            node,
            str(harness),
            str(built_site / "static-replay.js"),
            str(built_site / "replay" / "demo-run.jsonl"),
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    import json

    data = json.loads(result.stdout)
    expected = _recording_event_count(built_site / "replay" / "demo-run.jsonl")
    assert data["count"] == expected
