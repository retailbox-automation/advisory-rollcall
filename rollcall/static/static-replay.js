"use strict";

/*
 * Static replay shim for the GitHub Pages build.
 *
 * Loaded before app.js in site/index.html. It makes the unchanged app.js work without a backend:
 * - window.fetch is intercepted for /api/* and answers from an in-memory replay state.
 * - window.EventSource is intercepted for /api/runs/<id>/events and streams the recorded events
 *   from replay/demo-run.jsonl, paced by their original timestamps.
 *
 * Other URLs fall through to the original fetch / EventSource.
 */
(function () {
  if (window.__staticReplayLoaded) return;
  window.__staticReplayLoaded = true;

  const REPLAY_RUN_ID = "demo-run";
  const RECORDING_URL = "replay/demo-run.jsonl";

  const originalFetch = window.fetch ? window.fetch.bind(window) : null;
  const OriginalEventSource = window.EventSource;

  /* ---------- replay run state (mirrors rollcall/app.py RunState) ---------- */

  let run = null;

  function newRun() {
    return {
      run_id: REPLAY_RUN_ID,
      mode: "replay",
      status: "running",
      startedWall: performance.now(),
      elapsed: 0,
      clients: [],
      facts: [],
      advisories: [],
      conditions: [],
      verdicts: {},
      rollups: [],
      emails: [],
      errors: [],
      calls: [],
      summary: null,
    };
  }

  function advisorySummary(a) {
    return {
      id: a.ghsa_id || a.id,
      ghsa_id: a.ghsa_id || a.id,
      product: a.product,
      severity: a.severity,
      published: a.published_at || a.published,
      summary: a.summary,
    };
  }

  function accumulate(ev) {
    if (!run) return;
    const kind = ev.type;
    if (kind === "agency") {
      if (Array.isArray(ev.clients)) run.clients = ev.clients.slice();
    } else if (kind === "advisories") {
      if (Array.isArray(ev.advisories)) run.advisories = ev.advisories.map(advisorySummary);
    } else if (kind === "fact") {
      if (ev.fact && typeof ev.fact === "object") run.facts.push(ev.fact);
    } else if (kind === "condition") {
      if (ev.condition && typeof ev.condition === "object") run.conditions.push(ev.condition);
    } else if (kind === "verdict") {
      const v = ev.verdict;
      if (v && typeof v === "object") {
        const key = String(v.client_id) + "|" + String(v.product) + "|" + String(v.ghsa_id);
        run.verdicts[key] = v;
      }
    } else if (kind === "rollup") {
      let rollup = ev.rollup;
      if (!rollup || typeof rollup !== "object") {
        rollup = {};
        for (const key of Object.keys(ev)) {
          if (key !== "type" && key !== "t" && key !== "seq") rollup[key] = ev[key];
        }
      }
      if (rollup.client_id != null) {
        run.rollups = run.rollups.filter(function (r) { return r.client_id !== rollup.client_id; });
      }
      run.rollups.push(rollup);
    } else if (kind === "email") {
      if (ev.email && typeof ev.email === "object") run.emails.push(ev.email);
    } else if (kind === "call") {
      if (ev.call && typeof ev.call === "object") run.calls.push(ev.call);
    } else if (kind === "error") {
      run.errors.push({ where: ev.where, message: ev.message });
    }
    if (typeof ev.t === "number" && isFinite(ev.t)) run.elapsed = ev.t;
    if (kind === "done") {
      run.summary = ev.summary || null;
      run.status = "done";
    }
  }

  function snapshot() {
    const verdictCounts = {};
    for (const key of Object.keys(run.verdicts)) {
      const status = String(run.verdicts[key].status || "UNKNOWN");
      verdictCounts[status] = (verdictCounts[status] || 0) + 1;
    }
    const models = {};
    let cost = 0;
    for (const call of run.calls) {
      if (call.served_model) models[call.served_model] = (models[call.served_model] || 0) + 1;
      cost += Number(call.cost_usd || 0);
    }
    const elapsed = run.status === "done"
      ? run.elapsed
      : Math.max(run.elapsed, (performance.now() - run.startedWall) / 1000);
    return {
      run_id: run.run_id,
      mode: run.mode,
      status: run.status,
      elapsed_s: Math.round(elapsed * 1000) / 1000,
      clients: run.clients,
      facts: run.facts,
      advisories: run.advisories,
      conditions: run.conditions,
      verdict_counts: verdictCounts,
      rollups: run.rollups,
      emails: run.emails,
      calls: { count: run.calls.length, cost_usd: Math.round(cost * 1e8) / 1e8, models: models },
      errors: run.errors,
      summary: run.summary,
    };
  }

  /* ---------- fake fetch ---------- */

  function jsonResponse(body, status) {
    const code = status || 200;
    const text = JSON.stringify(body);
    if (typeof Response === "function") {
      return new Response(text, {
        status: code,
        headers: { "Content-Type": "application/json" },
      });
    }
    return {
      ok: code >= 200 && code < 300,
      status: code,
      json: function () { return Promise.resolve(body); },
      text: function () { return Promise.resolve(text); },
    };
  }

  function apiPath(url) {
    const raw = typeof url === "string" ? url : (url && url.url ? url.url : String(url));
    const at = raw.indexOf("/api/");
    if (at === -1) return null;
    let path = raw.slice(at);
    const cut = path.search(/[?#]/);
    if (cut !== -1) path = path.slice(0, cut);
    return path;
  }

  function replayFetch(input, init) {
    const path = apiPath(input);
    if (path === null) {
      if (!originalFetch) return Promise.reject(new Error("fetch is not available"));
      return originalFetch(input, init);
    }
    const method = String((init && init.method) || (input && input.method) || "GET").toUpperCase();

    if (path === "/api/health") {
      return Promise.resolve(jsonResponse({ ok: true, mode: "replay", key_configured: false }));
    }
    if (path === "/api/runs/latest") {
      return Promise.resolve(jsonResponse({ run_id: null }));
    }
    if (path === "/api/runs" && method === "POST") {
      run = newRun();
      return Promise.resolve(jsonResponse({ run_id: REPLAY_RUN_ID, mode: "replay" }));
    }
    const match = /^\/api\/runs\/([^/]+)$/.exec(path);
    if (match) {
      const runId = decodeURIComponent(match[1]);
      if (!run || runId !== run.run_id) {
        return Promise.resolve(jsonResponse({ detail: "run not found" }, 404));
      }
      return Promise.resolve(jsonResponse(snapshot()));
    }
    if (originalFetch) return originalFetch(input, init);
    return Promise.resolve(jsonResponse({ detail: "not found" }, 404));
  }

  if (originalFetch) {
    window.fetch = function (input, init) {
      return replayFetch(input, init);
    };
  }

  /* ---------- fake EventSource ---------- */

  function parseSpeed(url) {
    const raw = typeof url === "string" ? url : (url && url.url ? url.url : String(url));
    let value = null;
    const q = raw.indexOf("?");
    if (q !== -1) {
      let query = raw.slice(q + 1);
      const hash = query.indexOf("#");
      if (hash !== -1) query = query.slice(0, hash);
      value = new URLSearchParams(query).get("speed");
    }
    // Fall back to the page URL so ?speed=0 on index.html also replays instantly.
    if ((value === null || value === "") && typeof window !== "undefined" &&
        window.location && typeof window.location.search === "string") {
      value = new URLSearchParams(window.location.search).get("speed");
    }
    if (value === null || value === "") return 1;
    const speed = Number(value);
    if (!isFinite(speed) || speed < 0) return 1;
    return speed;
  }

  function makeMessageEvent(data) {
    if (typeof MessageEvent === "function") {
      return new MessageEvent("message", { data: data });
    }
    return { type: "message", data: data };
  }

  class ReplayEventSource {
    constructor(url) {
      const raw = typeof url === "string" ? url : (url && url.url ? url.url : String(url));
      const match = /\/api\/runs\/([^/]+)\/events(?:[?#]|$)/.exec(raw);
      if (!match) {
        if (OriginalEventSource) return new OriginalEventSource(url);
        throw new Error("EventSource is not available");
      }
      this.url = raw;
      this.readyState = 0; // CONNECTING
      this.onmessage = null;
      this.onerror = null;
      this.onopen = null;
      this._listeners = { message: [] };
      this._closed = false;
      this._timer = null;
      this._resolveSleep = null;
      this._speed = parseSpeed(raw);
      this._pump();
    }

    addEventListener(type, listener) {
      if (!type || typeof listener !== "function") return;
      if (!this._listeners[type]) this._listeners[type] = [];
      if (this._listeners[type].indexOf(listener) === -1) this._listeners[type].push(listener);
    }

    removeEventListener(type, listener) {
      const list = this._listeners[type];
      if (!list) return;
      const at = list.indexOf(listener);
      if (at !== -1) list.splice(at, 1);
    }

    dispatchEvent(event) {
      if (!event || event.type !== "message") return true;
      const handler = event.type === "message" ? this.onmessage : null;
      if (typeof handler === "function") {
        try { handler.call(this, event); } catch (err) { /* listener errors do not stop replay */ }
      }
      const list = (this._listeners[event.type] || []).slice();
      for (const fn of list) {
        try { fn.call(this, event); } catch (err) { /* ignore */ }
      }
      return true;
    }

    close() {
      if (this._closed) return;
      this._closed = true;
      this.readyState = 2; // CLOSED
      if (this._timer !== null) {
        clearTimeout(this._timer);
        this._timer = null;
      }
      if (this._resolveSleep) {
        const resolve = this._resolveSleep;
        this._resolveSleep = null;
        resolve();
      }
    }

    _sleep(ms) {
      if (this._closed) return Promise.resolve();
      return new Promise((resolve) => {
        this._resolveSleep = resolve;
        this._timer = setTimeout(() => {
          this._timer = null;
          this._resolveSleep = null;
          resolve();
        }, ms);
      });
    }

    _emit(ev, seq, t) {
      const out = {};
      for (const key of Object.keys(ev)) out[key] = ev[key];
      out.replayed = true;
      out.seq = seq;
      out.t = t;
      accumulate(out);
      this.dispatchEvent(makeMessageEvent(JSON.stringify(out)));
    }

    async _pump() {
      if (!originalFetch) return;
      let text = "";
      try {
        const res = await originalFetch(RECORDING_URL);
        if (!res.ok) throw new Error("HTTP " + res.status);
        text = await res.text();
      } catch (err) {
        if (this._closed) return;
        this.readyState = 2;
        if (typeof this.onerror === "function") {
          try { this.onerror.call(this, { type: "error" }); } catch (e) { /* ignore */ }
        }
        return;
      }
      if (this._closed) return;
      this.readyState = 1; // OPEN
      if (typeof this.onopen === "function") {
        try { this.onopen.call(this, { type: "open" }); } catch (e) { /* ignore */ }
      }

      const events = [];
      for (const line of text.split("\n")) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        try {
          const parsed = JSON.parse(trimmed);
          if (parsed && typeof parsed === "object") events.push(parsed);
        } catch (err) { /* skip malformed lines */ }
      }

      const speed = this._speed;
      const instant = speed === 0;
      const start = performance.now();
      for (let seq = 0; seq < events.length; seq += 1) {
        if (this._closed) return;
        const raw = events[seq];
        const originalT = Number(raw.t || 0) || 0;
        const scaledT = instant ? originalT : originalT / speed;
        if (!instant) {
          const delay = scaledT * 1000 - (performance.now() - start);
          if (delay > 0) await this._sleep(delay);
          if (this._closed) return;
        }
        this._emit(raw, seq, Math.round(scaledT * 1000) / 1000);
      }
    }
  }

  ReplayEventSource.CONNECTING = 0;
  ReplayEventSource.OPEN = 1;
  ReplayEventSource.CLOSED = 2;

  window.EventSource = ReplayEventSource;
})();
