"use strict";

(function () {
  const STATUSES = ["AFFECTED", "CHECK_VERSION", "NOT_AFFECTED", "VENDOR_MANAGED"];

  const el = {
    runBtn: document.getElementById("run-btn"),
    elapsed: document.getElementById("elapsed"),
    calls: document.getElementById("calls"),
    cost: document.getElementById("cost"),
    models: document.getElementById("models"),
    status: document.getElementById("status"),
    facts: document.getElementById("facts"),
    advisories: document.getElementById("advisories"),
    verdicts: document.getElementById("verdicts"),
    emails: document.getElementById("emails"),
    errors: document.getElementById("errors"),
  };

  let source = null;
  let timer = null;
  let startedAt = 0;
  let elapsedBase = 0;

  const state = {
    calls: 0,
    cost: 0,
    models: {},
    facts: [],
    advisories: [],
    verdicts: [],
    rollups: [],
    emails: [],
    errors: [],
  };

  function fmtTime(seconds) {
    return seconds.toFixed(1) + "s";
  }

  function tick() {
    const now = (performance.now() - startedAt) / 1000;
    el.elapsed.textContent = fmtTime(elapsedBase + now);
  }

  function startTimer() {
    stopTimer();
    elapsedBase = 0;
    startedAt = performance.now();
    el.elapsed.textContent = "0.0s";
    timer = setInterval(tick, 100);
  }

  function stopTimer() {
    if (timer !== null) {
      clearInterval(timer);
      timer = null;
    }
  }

  function text(tag, value, className) {
    const node = document.createElement(tag);
    node.textContent = value == null ? "" : String(value);
    if (className) node.className = className;
    return node;
  }

  function emptyItem(message) {
    return text("li", message, "empty");
  }

  function resetState() {
    state.calls = 0;
    state.cost = 0;
    state.models = {};
    state.facts = [];
    state.advisories = [];
    state.verdicts = [];
    state.rollups = [];
    state.emails = [];
    state.errors = [];
    renderCounters();
    renderAll();
  }

  function renderCounters() {
    el.calls.textContent = String(state.calls);
    el.cost.textContent = "$" + state.cost.toFixed(4);
    const models = Object.keys(state.models);
    el.models.textContent = models.length
      ? models.map(function (m) { return m + " ×" + state.models[m]; }).join(", ")
      : "—";
  }

  function renderFacts() {
    el.facts.replaceChildren();
    if (!state.facts.length) {
      el.facts.appendChild(emptyItem("No facts yet."));
      return;
    }
    state.facts.forEach(function (fact) {
      const li = document.createElement("li");
      if (fact.verified === false) li.className = "rejected";

      const head = document.createElement("div");
      head.appendChild(text("strong", fact.client_id));
      head.appendChild(document.createTextNode(" · " + (fact.product || "?") + " · "));
      head.appendChild(text("span", fact.version || "unknown version"));
      head.appendChild(document.createTextNode(" · " + (fact.hosting || "unknown hosting")));
      if (fact.host_label) head.appendChild(text("span", " @ " + fact.host_label, "muted"));
      if (fact.served_model) head.appendChild(text("span", fact.served_model, "chip"));
      if (fact.verified === false) {
        head.appendChild(text("span", fact.rejected_reason || "rejected", "chip rejected"));
      }
      li.appendChild(head);

      const evidence = Array.isArray(fact.evidence) ? fact.evidence : [];
      if (evidence.length) {
        const quote = evidence
          .map(function (e) { return "“" + e.quote + "” (" + e.doc_id + ")"; })
          .join("  ");
        li.title = quote;
        li.appendChild(text("span", "hover for evidence: " + evidence[0].doc_id, "evidence"));
      }
      el.facts.appendChild(li);
    });
  }

  function renderAdvisories() {
    el.advisories.replaceChildren();
    if (!state.advisories.length) {
      el.advisories.appendChild(emptyItem("No advisories yet."));
      return;
    }
    state.advisories.forEach(function (a) {
      const li = document.createElement("li");
      li.appendChild(text("span", a.severity || "unknown", "sev " + (a.severity || "unknown")));
      li.appendChild(text("strong", a.id || a.ghsa_id || "?"));
      li.appendChild(document.createTextNode(" · " + (a.product || "?")));
      if (a.published) {
        li.appendChild(text("span", " · " + String(a.published).slice(0, 10), "muted"));
      }
      li.appendChild(document.createElement("br"));
      li.appendChild(text("span", a.summary || ""));
      el.advisories.appendChild(li);
    });
  }

  function verdictRow(v) {
    const li = document.createElement("li");
    li.appendChild(text("strong", v.client_id));
    li.appendChild(document.createTextNode(" · " + (v.product || "") + " · " + (v.ghsa_id || "")));
    if (v.version) li.appendChild(text("span", " · v" + v.version, "muted"));
    if (v.fixed_in) li.appendChild(text("span", " · fixed in " + v.fixed_in, "muted"));
    return li;
  }

  function renderVerdicts() {
    el.verdicts.replaceChildren();
    const columns = {};

    if (state.rollups.length) {
      // Rollups: one entry per client with status counts / statuses.
      const buckets = {};
      STATUSES.forEach(function (s) { buckets[s] = []; });
      state.rollups.forEach(function (rollup) {
        const statuses = rollup.statuses || rollup.status_counts || rollup.counts || null;
        const label = rollup.client_id || rollup.client || "?";
        if (statuses && typeof statuses === "object") {
          Object.keys(statuses).forEach(function (status) {
            const count = statuses[status];
            if (!buckets[status]) buckets[status] = [];
            if (count > 0) {
              buckets[status].push(text("li", label + " ×" + count));
            }
          });
        } else if (rollup.status) {
          if (!buckets[rollup.status]) buckets[rollup.status] = [];
          buckets[rollup.status].push(text("li", label));
        }
      });
      const keys = Object.keys(buckets);
      keys.forEach(function (status) { columns[status] = buckets[status]; });
    } else {
      STATUSES.forEach(function (s) { columns[s] = []; });
      state.verdicts.forEach(function (v) {
        const status = v.status || "UNKNOWN";
        if (!columns[status]) columns[status] = [];
        columns[status].push(verdictRow(v));
      });
    }

    Object.keys(columns).forEach(function (status) {
      const column = document.createElement("div");
      column.className = "column";
      const heading = document.createElement("h3");
      heading.appendChild(document.createTextNode(status + " "));
      heading.appendChild(text("span", "(" + columns[status].length + ")", "count"));
      column.appendChild(heading);
      const ul = document.createElement("ul");
      if (!columns[status].length) {
        ul.appendChild(emptyItem("—"));
      } else {
        columns[status].forEach(function (node) { ul.appendChild(node); });
      }
      column.appendChild(ul);
      el.verdicts.appendChild(column);
    });
  }

  function renderEmails() {
    el.emails.replaceChildren();
    if (!state.emails.length) {
      el.emails.appendChild(text("p", "No email drafts yet.", "empty"));
      return;
    }
    state.emails.forEach(function (email) {
      const box = document.createElement("div");
      box.className = "email";
      box.appendChild(text("div", (email.client_id || "?") + " — " + (email.subject || ""), "subject"));
      box.appendChild(text("pre", email.body || ""));
      if (Array.isArray(email.problems) && email.problems.length) {
        box.appendChild(text("div", "Problems: " + email.problems.join("; "), "muted"));
      }
      el.emails.appendChild(box);
    });
  }

  function renderErrors() {
    el.errors.replaceChildren();
    if (!state.errors.length) {
      el.errors.appendChild(emptyItem("No errors."));
      return;
    }
    state.errors.forEach(function (err) {
      const where = err.where ? "[" + err.where + "] " : "";
      el.errors.appendChild(text("li", where + (err.message || "")));
    });
  }

  function renderAll() {
    renderFacts();
    renderAdvisories();
    renderVerdicts();
    renderEmails();
    renderErrors();
  }

  function handleEvent(event) {
    switch (event.type) {
      case "advisories":
        if (Array.isArray(event.advisories)) {
          state.advisories = event.advisories.map(function (a) {
            return {
              id: a.ghsa_id || a.id,
              product: a.product,
              severity: a.severity,
              published: a.published_at || a.published,
              summary: a.summary,
            };
          });
          renderAdvisories();
        }
        break;
      case "fact":
        if (event.fact) {
          const idx = state.facts.findIndex(function (f) {
            return f.client_id === event.fact.client_id && f.product === event.fact.product;
          });
          if (idx >= 0) state.facts[idx] = event.fact;
          else state.facts.push(event.fact);
          renderFacts();
        }
        break;
      case "condition":
        // Conditions are part of the state endpoint; nothing to show in this page.
        break;
      case "verdict":
        if (event.verdict) {
          const v = event.verdict;
          const idx = state.verdicts.findIndex(function (x) {
            return x.client_id === v.client_id && x.product === v.product && x.ghsa_id === v.ghsa_id;
          });
          if (idx >= 0) state.verdicts[idx] = v;
          else state.verdicts.push(v);
          if (!state.rollups.length) renderVerdicts();
        }
        break;
      case "rollup":
        if (event.rollup) {
          const r = event.rollup;
          const idx = state.rollups.findIndex(function (x) {
            return x.client_id && x.client_id === r.client_id;
          });
          if (idx >= 0) state.rollups[idx] = r;
          else state.rollups.push(r);
          renderVerdicts();
        }
        break;
      case "email":
        if (event.email) {
          state.emails.push(event.email);
          renderEmails();
        }
        break;
      case "call": {
        const call = event.call || {};
        state.calls += 1;
        state.cost += Number(call.cost_usd || 0);
        if (call.served_model) {
          state.models[call.served_model] = (state.models[call.served_model] || 0) + 1;
        }
        renderCounters();
        break;
      }
      case "error":
        state.errors.push({ where: event.where, message: event.message });
        renderErrors();
        break;
      case "done":
        finishRun("done");
        break;
      default:
        // Unknown event types are ignored by this page but still streamed by the API.
        break;
    }
  }

  function finishRun(statusText) {
    stopTimer();
    el.status.textContent = statusText;
    el.runBtn.disabled = false;
    if (source) {
      source.close();
      source = null;
    }
  }

  async function startRun() {
    el.runBtn.disabled = true;
    el.status.textContent = "starting";
    resetState();
    startTimer();
    let info;
    try {
      const response = await fetch("/api/runs", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      if (!response.ok) {
        const detail = await response.text();
        throw new Error("HTTP " + response.status + ": " + detail);
      }
      info = await response.json();
    } catch (err) {
      state.errors.push({ where: "start", message: err.message || String(err) });
      renderErrors();
      finishRun("failed");
      return;
    }

    el.status.textContent = info.mode === "replay" ? "running (replay)" : "running";
    source = new EventSource("/api/runs/" + encodeURIComponent(info.run_id) + "/events");
    source.onmessage = function (message) {
      try {
        handleEvent(JSON.parse(message.data));
      } catch (err) {
        // ignore malformed event
      }
    };
    source.onerror = function () {
      if (source && source.readyState === EventSource.CLOSED && el.status.textContent.startsWith("running")) {
        finishRun("disconnected");
      }
    };
  }

  el.runBtn.addEventListener("click", startRun);
  resetState();

  // If the page is reloaded during or after a run, attach to the latest one.
  fetch("/api/runs/latest")
    .then(function (response) { return response.ok ? response.json() : null; })
    .then(function (latest) {
      if (!latest || !latest.run_id) return;
      return fetch("/api/runs/" + encodeURIComponent(latest.run_id))
        .then(function (response) { return response.ok ? response.json() : null; })
        .then(function (snapshot) {
          if (!snapshot || snapshot.status !== "running") return;
          el.runBtn.disabled = true;
          el.status.textContent = "running";
          startTimer();
          source = new EventSource("/api/runs/" + encodeURIComponent(latest.run_id) + "/events");
          source.onmessage = function (message) {
            try { handleEvent(JSON.parse(message.data)); } catch (err) { /* ignore */ }
          };
        });
    })
    .catch(function () { /* no previous run */ });
})();
