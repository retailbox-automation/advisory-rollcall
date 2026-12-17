"use strict";

/* Rollcall register screen: vanilla JS, DOM built with createElement/textContent (no innerHTML). */
(function () {
  const icon = window.Icons.icon;

  const STATUS_ORDER = ["AFFECTED", "CHECK_VERSION", "NOT_AFFECTED", "VENDOR_MANAGED"];
  const STATUS_RANK = { AFFECTED: 0, CHECK_VERSION: 1, VENDOR_MANAGED: 2, NOT_AFFECTED: 3 };
  const EXPLOIT_RANK = { HIGH: 0, MEDIUM: 1, LOW: 2, UNKNOWN: 3 };
  const GROUP_META = {
    AFFECTED: { label: "Affected", color: "red", icon: "alert", stamp: "AFFECTED", def: 3 },
    CHECK_VERSION: { label: "Check version", color: "amber", icon: "help", stamp: "CHECK", def: 2 },
    NOT_AFFECTED: { label: "Clear", color: "green", icon: "check-circle", stamp: "CLEAR", def: 1 },
    VENDOR_MANAGED: { label: "Vendor managed", color: "grey", icon: "cloud", stamp: "VENDOR", def: 1 },
    PENDING: { label: "Reading folders", color: "grey", icon: "dots", stamp: "PENDING", def: 6 },
  };
  const GROUP_KEYS = ["PENDING", "AFFECTED", "CHECK_VERSION", "NOT_AFFECTED", "VENDOR_MANAGED"];
  const PRODUCT_NAMES = {
    n8n: "n8n",
    flowise: "Flowise",
    directus: "Directus",
    nocodb: "NocoDB",
    budibase: "Budibase",
    langflow: "Langflow",
  };
  const HOSTING_LABEL = {
    ours: "Our hosting",
    client: "Client hosting",
    vendor_cloud: "Vendor cloud",
    unknown: "Unknown",
  };
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const FILTER_OPTIONS = [
    { key: null, label: "All clients" },
    { key: "AFFECTED", label: "Affected" },
    { key: "CHECK_VERSION", label: "Check version" },
    { key: "NOT_AFFECTED", label: "Clear" },
    { key: "VENDOR_MANAGED", label: "Vendor managed" },
  ];

  /* ---------- tiny DOM helper ---------- */

  function h(tag, props, ...kids) {
    const node = document.createElement(tag);
    if (props) {
      for (const key of Object.keys(props)) {
        const value = props[key];
        if (value == null || value === false) continue;
        if (key === "class") node.className = value;
        else if (key === "text") node.textContent = value;
        else if (key === "dataset") Object.assign(node.dataset, value);
        else if (key.startsWith("on") && typeof value === "function") {
          node.addEventListener(key.slice(2), value);
        } else if (value === true) node.setAttribute(key, "");
        else node.setAttribute(key, String(value));
      }
    }
    appendKids(node, kids);
    return node;
  }

  function appendKids(node, kids) {
    for (const kid of kids) {
      if (kid == null || kid === false) continue;
      if (Array.isArray(kid)) appendKids(node, kid);
      else if (kid instanceof Node) node.appendChild(kid);
      else node.appendChild(document.createTextNode(String(kid)));
    }
  }

  function ic(name, size, cls) {
    const svg = icon(name, size);
    if (cls) svg.classList.add(cls);
    return svg;
  }

  /* ---------- element handles ---------- */

  const el = {
    elapsed: document.getElementById("elapsed"),
    calls: document.getElementById("calls"),
    cost: document.getElementById("cost"),
    models: document.getElementById("models"),
    runBtn: document.getElementById("run-btn"),
    runLabel: document.getElementById("run-label"),
    runIco: document.querySelector("#run-btn .btn-ico"),
    replayPill: document.getElementById("replay-pill"),
    advSelector: document.getElementById("adv-selector"),
    rail: document.getElementById("rail"),
    railToggle: document.getElementById("rail-toggle"),
    advSelectorLabel: document.getElementById("adv-selector-label"),
    advDropdown: document.getElementById("adv-dropdown"),
    advList: document.getElementById("adv-list"),
    advMore: document.getElementById("adv-more"),
    notesList: document.getElementById("notes-list"),
    viewNotes: document.getElementById("view-notes"),
    clientCount: document.getElementById("client-count"),
    search: document.getElementById("search"),
    filterBtn: document.getElementById("filter-btn"),
    filterLabel: document.getElementById("filter-label"),
    filterMenu: document.getElementById("filter-menu"),
    tableBody: document.getElementById("table-body"),
    tableScroll: document.getElementById("table-scroll"),
    detailInner: document.getElementById("detail-inner"),
    tooltip: document.getElementById("tooltip"),
    toasts: document.getElementById("toasts"),
    modal: document.getElementById("modal"),
    modalTitle: document.getElementById("modal-title"),
    modalBody: document.getElementById("modal-body"),
    modalClose: document.getElementById("modal-close"),
  };

  /* ---------- state ---------- */

  function freshState() {
    return {
      runId: null,
      running: false,
      replayed: false,
      lastSeq: -1,
      advisories: [],
      conditions: {},
      clientNames: {},
      factsByClient: {},
      rollups: {},
      provisional: {},
      verdictsByClient: {},
      emails: {},
      probes: {},
      calls: 0,
      cost: 0,
      models: {},
      knownClients: new Set(),
      clientOrder: [],
      fresh: new Set(),
      prevStatus: {},
      probeChanged: new Set(),
      flipAt: {},
      // UI
      selectedId: null,
      userPicked: false,
      userCleared: false,
      search: "",
      filterStatus: null,
      advBatch: null,
      advExpanded: false,
      ghsaExpanded: {},
      advOpen: false,
      filterOpen: false,
      groups: {
        PENDING: { collapsed: false, showAll: false },
        AFFECTED: { collapsed: false, showAll: false },
        CHECK_VERSION: { collapsed: false, showAll: false },
        NOT_AFFECTED: { collapsed: false, showAll: false },
        VENDOR_MANAGED: { collapsed: false, showAll: false },
      },
      modalClient: null,
    };
  }

  let state = freshState();
  let source = null;

  /* ---------- timer ---------- */

  let timerId = null;
  let timerRunning = false;
  let timerBaseT = null;
  let timerBaseWall = 0;
  let timerLastT = 0;

  function fmtMMSS(seconds) {
    const total = Math.max(0, Math.floor(seconds || 0));
    const m = Math.floor(total / 60);
    const s = total % 60;
    return String(m).padStart(2, "0") + ":" + String(s).padStart(2, "0");
  }

  function updateTimerDisplay() {
    let seconds;
    if (timerRunning && timerBaseT != null) {
      seconds = timerBaseT + (performance.now() - timerBaseWall) / 1000;
    } else {
      seconds = timerLastT;
    }
    el.elapsed.textContent = fmtMMSS(seconds);
  }

  function startTimerAt(t) {
    timerBaseT = t;
    timerBaseWall = performance.now();
    timerLastT = t;
    timerRunning = true;
    if (timerId != null) clearInterval(timerId);
    timerId = setInterval(updateTimerDisplay, 200);
    updateTimerDisplay();
  }

  function stopTimer() {
    if (timerId != null) clearInterval(timerId);
    timerId = null;
    timerRunning = false;
  }

  function resetTimer() {
    stopTimer();
    timerBaseT = null;
    timerLastT = 0;
    updateTimerDisplay();
  }

  function noteEventTime(ev) {
    if (typeof ev.t !== "number" || !isFinite(ev.t)) return;
    if (timerBaseT == null) startTimerAt(ev.t);
    timerLastT = ev.t;
    if (timerRunning) updateTimerDisplay();
  }

  /* ---------- formatting helpers ---------- */

  function shortModel(model) {
    if (!model) return "";
    return String(model)
      .replace(/^accounts\/fireworks\/models\//, "")
      .replace(/(-1214-ultrafast|-ultrafast)$/, "");
  }

  function productName(key) {
    if (!key) return "—";
    return PRODUCT_NAMES[key] || key;
  }

  function fmtDate(isoDate) {
    const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(String(isoDate || ""));
    if (!m) return "date unknown";
    const month = MONTHS[parseInt(m[2], 10) - 1] || "";
    return month + " " + parseInt(m[3], 10) + ", " + m[1];
  }

  function capitalize(s) {
    if (!s) return "";
    return s.charAt(0).toUpperCase() + s.slice(1);
  }

  function docKind(docId) {
    const m = /_([a-z]+)\.[a-z0-9]+$/i.exec(String(docId || ""));
    return m ? m[1].toLowerCase() : "other";
  }

  function docIconName(kind) {
    if (kind === "email") return "mail";
    if (kind === "chat") return "chat";
    return "doc";
  }

  function usersFromExposure(exposure) {
    const count = exposure && typeof exposure.user_count === "number" ? exposure.user_count : null;
    if (count == null) return null;
    return count === 1 ? "1 user" : count + " users";
  }

  /* ---------- client data accessors ---------- */

  function factFor(cid, product) {
    const facts = state.factsByClient[cid];
    if (!facts) return null;
    return facts[product] || null;
  }

  function allFacts() {
    const out = [];
    for (const cid of Object.keys(state.factsByClient)) {
      const facts = state.factsByClient[cid];
      for (const product of Object.keys(facts)) out.push(facts[product]);
    }
    return out;
  }

  function verifiedFacts(cid) {
    const facts = state.factsByClient[cid] || {};
    return Object.keys(facts)
      .map(function (p) { return facts[p]; })
      .filter(function (f) { return f && f.verified !== false; });
  }

  function clientStatus(cid) {
    const r = state.rollups[cid];
    return r && r.status ? r.status : "PENDING";
  }

  function clientName(cid) {
    if (state.clientNames[cid]) return state.clientNames[cid];
    const r = state.rollups[cid];
    if (r && r.client_name) return r.client_name;
    const any = (state.factsByClient[cid] || {});
    const first = Object.keys(any)[0];
    if (first && any[first].client_name) return any[first].client_name;
    return cid;
  }

  function hasRealName(cid) {
    if (state.clientNames[cid]) return true;
    const r = state.rollups[cid];
    return !!(r && r.client_name);
  }

  function productsFor(cid) {
    const r = state.rollups[cid];
    if (r && Array.isArray(r.products) && r.products.length) {
      return r.products.slice().sort(function (a, b) {
        const ra = STATUS_RANK[a.status] != null ? STATUS_RANK[a.status] : 9;
        const rb = STATUS_RANK[b.status] != null ? STATUS_RANK[b.status] : 9;
        return ra - rb;
      });
    }
    const facts = state.factsByClient[cid] || {};
    const out = [];
    for (const p of Object.keys(facts)) {
      const f = facts[p];
      if (!f || f.verified === false) continue;
      out.push({
        product: p,
        version: f.version == null ? null : f.version,
        hosting: f.hosting || "unknown",
        host_label: f.host_label || null,
        status: "PENDING",
        exploitability: "UNKNOWN",
        affecting_advisories: [],
        fixed_in: null,
        reasons: [],
      });
    }
    return out;
  }

  function mainProduct(cid) {
    const list = productsFor(cid);
    return list.length ? list[0] : null;
  }

  function rollupProduct(cid, product) {
    const r = state.rollups[cid];
    if (!r || !Array.isArray(r.products)) return null;
    return r.products.find(function (p) { return p.product === product; }) || null;
  }

  function probeMethodFromReasons(reasons) {
    const list = Array.isArray(reasons) ? reasons : [];
    let method = "none";
    for (const reason of list) {
      const m = /live probe via ([a-z_]+)/i.exec(String(reason));
      if (m) method = m[1].toLowerCase();
    }
    return method;
  }

  function probeMethodLabel(probe) {
    const method = probe && probe.method ? probe.method : "none";
    if (method === "owner_login") return "owner login";
    if (method === "metrics") return "metrics";
    return method;
  }

  function probeEvidencePath(probe) {
    if (probe && probe.evidence_url) {
      const raw = String(probe.evidence_url);
      const stripped = raw.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/]*/i, "");
      const path = stripped.split(/[?#]/)[0];
      if (path) return path;
    }
    if (probe && probe.method === "metrics") return "/metrics";
    if (probe && probe.method === "owner_login") return "/rest/settings";
    return "";
  }

  function probeFor(cid, product) {
    const probe = state.probes[cid];
    if (probe) return probe;
    const pr = rollupProduct(cid, product);
    if (!pr || pr.version_source !== "live probe") return null;
    const fact = factFor(cid, product);
    return {
      host: pr.host_label,
      version: pr.version,
      method: probeMethodFromReasons(pr.reasons),
      owner_setup_pending: !!(fact && fact.exposure && fact.exposure.owner_setup_pending === true),
      evidence_url: null,
      snippet: null,
    };
  }

  function pickShortReason(reasons) {
    const list = Array.isArray(reasons) ? reasons : [];
    const find = function (re) {
      for (const reason of list) if (re.test(reason)) return reason;
      return null;
    };
    const one = find(/only one person has a login/i);
    if (one) return "only one person has a login";
    const owner = find(/owner account was never created/i);
    if (owner) return "owner account never created";
    const admin = find(/logged-in admin is needed/i);
    if (admin) return "admin login required";
    const vpn = find(/not internet exposed/i);
    if (vpn) return "behind VPN or internal";
    const noLogin = find(/no login is needed/i);
    if (noLogin) return "no login needed";
    const exposed = find(/internet exposed/i);
    if (exposed) return "publicly reachable";
    const internalOnly = find(/not known to be internal-only/i);
    if (internalOnly) return "no login needed";
    const loginUnknown = find(/login requirement unknown/i);
    if (loginUnknown) return "login requirement unknown";
    const exposureUnknown = find(/internet exposure unknown/i);
    if (exposureUnknown) return "internet exposure unknown";
    return list.length ? list[0] : "";
  }

  function pickMainReason(reasons) {
    const list = Array.isArray(reasons) ? reasons : [];
    const find = function (re) {
      for (const reason of list) if (re.test(reason)) return reason;
      return null;
    };
    const owner = find(/owner account was never created/i);
    if (owner) return capitalize(owner);
    const one = find(/only one person has a login/i);
    if (one) return capitalize(one);
    const admin = find(/logged-in admin is needed/i);
    if (admin) return capitalize(admin);
    const vpn = find(/not internet exposed/i);
    if (vpn) return capitalize(vpn);
    const noLogin = find(/no login is needed/i);
    if (noLogin) return capitalize(noLogin);
    const loginUnknown = find(/login requirement unknown/i);
    if (loginUnknown) return capitalize(loginUnknown);
    const exposureUnknown = find(/internet exposure unknown/i);
    if (exposureUnknown) return capitalize(exposureUnknown);
    return list.length ? capitalize(list[0]) : "";
  }

  function deriveReason(cid, product) {
    const fact = factFor(cid, product);
    const exp = (fact && fact.exposure) || {};
    if (exp.owner_setup_pending === true) {
      return "owner account was never created — anyone who reaches the URL can claim it";
    }
    if (exp.user_count === 1) return "only one person has a login";
    if (exp.internet_exposed === false) return "not internet exposed (behind VPN or internal)";
    if (exp.internet_exposed === true) return "internet exposed";
    return "review the advisory conditions";
  }

  function exploitInfo(cid, product) {
    const byProduct = state.verdictsByClient[cid] || {};
    const verdicts = (byProduct[product] || []).filter(function (v) { return v.status === "AFFECTED"; });
    if (verdicts.length) {
      const worst = verdicts.slice().sort(function (a, b) {
        const ra = EXPLOIT_RANK[a.exploitability] != null ? EXPLOIT_RANK[a.exploitability] : 9;
        const rb = EXPLOIT_RANK[b.exploitability] != null ? EXPLOIT_RANK[b.exploitability] : 9;
        return ra - rb;
      })[0];
      return {
        level: worst.exploitability || "UNKNOWN",
        reason: pickShortReason(worst.reasons),
        fullReason: pickMainReason(worst.reasons),
      };
    }
    const r = state.rollups[cid];
    const pr = r && Array.isArray(r.products)
      ? r.products.find(function (p) { return p.product === product; })
      : null;
    if (!pr || pr.status !== "AFFECTED") return null;
    const derived = deriveReason(cid, product);
    return {
      level: pr.exploitability || "UNKNOWN",
      reason: pickShortReason([derived]),
      fullReason: capitalize(derived),
    };
  }

  function worstAdvisory(cid, product) {
    const byProduct = state.verdictsByClient[cid] || {};
    const verdicts = (byProduct[product] || []).filter(function (v) { return v.status === "AFFECTED"; });
    if (verdicts.length) {
      const worst = verdicts.slice().sort(function (a, b) {
        const ra = EXPLOIT_RANK[a.exploitability] != null ? EXPLOIT_RANK[a.exploitability] : 9;
        const rb = EXPLOIT_RANK[b.exploitability] != null ? EXPLOIT_RANK[b.exploitability] : 9;
        return ra - rb;
      })[0];
      const reasons = Array.isArray(worst.reasons) ? worst.reasons : [];
      const probePending = !!(worst.probe && worst.probe.owner_setup_pending === true) &&
        reasons.some(function (r) { return /owner account was never created/i.test(String(r)); });
      return {
        ghsaId: worst.ghsa_id || null,
        exploitability: worst.exploitability || "UNKNOWN",
        probe: probePending ? worst.probe : null,
      };
    }
    // Snapshot fallback: no per-advisory verdicts in the state endpoint.
    const pr = rollupProduct(cid, product);
    if (!pr || pr.status !== "AFFECTED") return null;
    const affecting = Array.isArray(pr.affecting_advisories) ? pr.affecting_advisories : [];
    const probe = state.probes[cid] || null;
    const fact = factFor(cid, product);
    const ownerPending = !!(probe && probe.owner_setup_pending === true &&
      fact && fact.exposure && fact.exposure.owner_setup_pending === true);
    return {
      ghsaId: affecting[0] || null,
      exploitability: pr.exploitability || "UNKNOWN",
      probe: ownerPending ? probe : null,
    };
  }

  /* ---------- advisories ---------- */

  function advisoryGroups() {
    const map = new Map();
    for (const a of state.advisories) {
      const date = a.published ? String(a.published).slice(0, 10) : "unknown";
      const key = a.product + "|" + date;
      if (!map.has(key)) map.set(key, { key: key, product: a.product, date: date, items: [] });
      map.get(key).items.push(a);
    }
    const groups = Array.from(map.values());
    groups.sort(function (a, b) {
      if (a.date !== b.date) return a.date < b.date ? 1 : -1;
      if (b.items.length !== a.items.length) return b.items.length - a.items.length;
      return a.product.localeCompare(b.product);
    });
    return groups;
  }

  function defaultBatchKey(groups) {
    if (!groups.length) return null;
    let newest = groups[0].date;
    for (const g of groups) if (g.date > newest) newest = g.date;
    const onNewest = groups.filter(function (g) { return g.date === newest; });
    onNewest.sort(function (a, b) {
      if (b.items.length !== a.items.length) return b.items.length - a.items.length;
      return a.product.localeCompare(b.product);
    });
    return onNewest[0].key;
  }

  function batchLabel(group) {
    const n = group.items.length;
    return group.product + " · " + n + (n === 1 ? " advisory" : " advisories") + " · " + fmtDate(group.date);
  }

  function conditionLine(ghsaId) {
    const cond = state.conditions[ghsaId];
    let iconName = "help";
    let label = "Not stated";
    if (cond) {
      if (cond.min_role === "admin") {
        iconName = "key";
        label = "Admin only";
      } else if (cond.requires_login === "no") {
        iconName = "lock-open";
        label = "No login needed";
      } else if (cond.requires_login === "yes") {
        iconName = "person";
        label = "Needs a logged-in member";
      }
    }
    return h("div", { class: "adv-cond" }, ic(iconName, 16), h("span", null, label));
  }

  /* ---------- notes / docs ---------- */

  function docsFor(cid) {
    const map = new Map();
    const facts = state.factsByClient[cid] || {};
    for (const product of Object.keys(facts)) {
      const fact = facts[product];
      const evidence = (fact && fact.evidence) || [];
      for (const ev of evidence) {
        if (!ev || !ev.doc_id) continue;
        if (!map.has(ev.doc_id)) {
          map.set(ev.doc_id, { doc_id: ev.doc_id, kind: docKind(ev.doc_id), quotes: [] });
        }
        const quote = ev.quote || "";
        if (quote && map.get(ev.doc_id).quotes.indexOf(quote) === -1) {
          map.get(ev.doc_id).quotes.push(quote);
        }
      }
    }
    return Array.from(map.values()).sort(function (a, b) {
      return a.doc_id < b.doc_id ? 1 : a.doc_id > b.doc_id ? -1 : 0;
    });
  }

  /* ---------- header ---------- */

  function setReplay(on) {
    state.replayed = !!on;
    if (el.replayPill) el.replayPill.hidden = !on;
  }

  function updateRunButton() {
    el.runBtn.disabled = state.running;
    el.runLabel.textContent = state.running ? "Running…" : "Run roll call";
    if (el.runIco) el.runIco.hidden = state.running;
  }

  function updateHeaderStats() {
    el.calls.textContent = String(state.calls);
    el.cost.textContent = "$" + state.cost.toFixed(2);
    const entries = Object.keys(state.models).map(function (m) { return [m, state.models[m]]; });
    entries.sort(function (a, b) { return b[1] - a[1] || a[0].localeCompare(b[0]); });
    const fullModels = entries.length
      ? entries.map(function (e) { return e[0] + " ×" + e[1]; }).join(" · ")
      : "—";
    el.models.title = fullModels;
    // On narrow screens the header shows only the top model and "+N"; the title has the full breakdown.
    const narrow = window.matchMedia && window.matchMedia("(max-width: 1500px)").matches;
    el.models.textContent = narrow && entries.length > 1
      ? entries[0][0] + " ×" + entries[0][1] + " +" + (entries.length - 1)
      : fullModels;
    const n = state.knownClients.size;
    el.clientCount.textContent = n + (n === 1 ? " client" : " clients");
  }

  function updateCounters() {
    const counts = { AFFECTED: 0, CHECK_VERSION: 0, NOT_AFFECTED: 0, VENDOR_MANAGED: 0 };
    for (const cid of Object.keys(state.rollups)) {
      const status = state.rollups[cid] && state.rollups[cid].status;
      if (counts[status] != null) counts[status] += 1;
    }
    for (const key of Object.keys(counts)) {
      const node = document.getElementById("cnt-" + key);
      if (node) node.textContent = String(counts[key]);
    }
  }

  /* ---------- left rail ---------- */

  function renderRail() {
    const groups = advisoryGroups();
    if (!groups.length) {
      state.advBatch = null;
    } else if (!state.advBatch || !groups.some(function (g) { return g.key === state.advBatch; })) {
      state.advBatch = defaultBatchKey(groups);
    }
    const current = groups.find(function (g) { return g.key === state.advBatch; }) || null;

    el.advSelector.disabled = !current;
    el.advSelectorLabel.textContent = current ? batchLabel(current) : "No advisories yet";
    el.advSelector.setAttribute("aria-expanded", state.advOpen ? "true" : "false");

    el.advDropdown.hidden = !state.advOpen || !groups.length;
    if (state.advOpen && groups.length) {
      el.advDropdown.replaceChildren(
        ...groups.map(function (g) {
          return h(
            "button",
            {
              class: "adv-option" + (g.key === state.advBatch ? " active" : ""),
              type: "button",
              role: "option",
              "aria-selected": g.key === state.advBatch ? "true" : "false",
              onclick: function () {
                state.advBatch = g.key;
                state.advExpanded = false;
                state.advOpen = false;
                scheduleRender();
              },
            },
            batchLabel(g)
          );
        })
      );
    }

    el.advList.replaceChildren();
    el.advMore.hidden = true;
    if (!current) {
      el.advList.appendChild(h("li", { class: "rail-empty" }, "No advisories yet."));
    } else {
      const items = current.items.slice().sort(function (a, b) {
        return String(a.published || "").localeCompare(String(b.published || ""));
      });
      const shown = state.advExpanded ? items : items.slice(0, 3);
      for (const a of shown) {
        const sev = String(a.severity || "unknown").toLowerCase();
        const sevClass = sev === "critical" ? "sev-critical" : sev === "high" ? "sev-high" : "sev-low";
        el.advList.appendChild(
          h(
            "li",
            { class: "adv-item" },
            h(
              "div",
              { class: "adv-top" },
              h("span", { class: "ghsa" }, a.id || "?"),
              h("span", { class: "sev " + sevClass }, sev)
            ),
            h("div", { class: "adv-summary" }, a.summary || "(no summary)"),
            conditionLine(a.id)
          )
        );
      }
      if (items.length > 3) {
        el.advMore.hidden = false;
        const remaining = items.length - 3;
        el.advMore.replaceChildren(
          h("span", null, state.advExpanded ? "Show fewer advisories" : "Show " + remaining + " more advisories"),
          ic(state.advExpanded ? "chevron-up" : "chevron-down", 15)
        );
        el.advMore.onclick = function () {
          state.advExpanded = !state.advExpanded;
          scheduleRender();
        };
      }
    }

    renderNotesRail();
  }

  function renderNotesRail() {
    el.notesList.replaceChildren();
    const cid = state.selectedId;
    if (!cid || !state.knownClients.has(cid)) {
      el.notesList.appendChild(h("li", { class: "rail-empty" }, "Select a client to see its source notes."));
      el.viewNotes.disabled = true;
      return;
    }
    const docs = docsFor(cid);
    el.viewNotes.disabled = docs.length === 0;
    if (!docs.length) {
      el.notesList.appendChild(h("li", { class: "rail-empty" }, "No notes recorded for this client yet."));
      return;
    }
    for (const doc of docs) {
      el.notesList.appendChild(
        h(
          "li",
          null,
          h(
            "button",
            { class: "note-row", type: "button", onclick: function () { openNotes(cid); } },
            ic(docIconName(doc.kind), 16),
            h("span", { class: "note-id" }, doc.doc_id),
            ic("chevron-right", 15, "note-chev")
          )
        )
      );
    }
  }

  /* ---------- center table ---------- */

  function matchesFilter(cid, status) {
    if (state.filterStatus && state.filterStatus !== status) return false;
    const q = state.search.trim().toLowerCase();
    if (!q) return true;
    const name = clientName(cid).toLowerCase();
    return name.indexOf(q) !== -1 || cid.toLowerCase().indexOf(q) !== -1;
  }

  function changedByProbe(cid) {
    if (state.probeChanged.has(cid)) return true;
    const prev = state.prevStatus[cid];
    if (prev && prev !== clientStatus(cid) && state.probes[cid]) return true;
    // Snapshot reconstruction: a probed client whose final status is no longer CHECK_VERSION.
    return !!state.probes[cid] && clientStatus(cid) !== "CHECK_VERSION";
  }

  function exploitLevelRank(cid) {
    const main = mainProduct(cid);
    if (!main) return 9;
    const info = exploitInfo(cid, main.product);
    const level = (info && info.level) || main.exploitability || "UNKNOWN";
    return EXPLOIT_RANK[level] != null ? EXPLOIT_RANK[level] : 9;
  }

  function compareClientsInGroup(a, b, groupKey) {
    if (groupKey === "AFFECTED") {
      const ra = exploitLevelRank(a);
      const rb = exploitLevelRank(b);
      if (ra !== rb) return ra - rb;
    }
    if (groupKey === "CHECK_VERSION") {
      const pa = state.probes[a] ? 0 : 1;
      const pb = state.probes[b] ? 0 : 1;
      if (pa !== pb) return pa - pb;
    } else {
      const ca = changedByProbe(a) ? 0 : 1;
      const cb = changedByProbe(b) ? 0 : 1;
      if (ca !== cb) return ca - cb;
    }
    return clientName(a).localeCompare(clientName(b)) || a.localeCompare(b);
  }

  function orderedClients(statusFilter) {
    const out = [];
    for (const key of GROUP_KEYS) {
      if (key === "PENDING" && statusFilter) continue;
      if (statusFilter && statusFilter !== key) continue;
      const group = state.clientOrder.filter(function (cid) {
        return clientStatus(cid) === key;
      });
      group.sort(function (a, b) {
        return compareClientsInGroup(a, b, key);
      });
      for (const cid of group) out.push(cid);
    }
    return out;
  }

  function statusStamp(status, extraClass) {
    const meta = GROUP_META[status] || GROUP_META.PENDING;
    return h("span", { class: "stamp stamp-" + status + (extraClass ? " " + extraClass : "") }, meta.stamp);
  }

  function statusCell(cid, status, variant) {
    if (status === "PENDING") {
      return h(
        "div",
        { class: "status-cell" },
        h("span", { class: "pending-dots", "aria-label": "pending" }, h("i"), h("i"), h("i"))
      );
    }
    const prev = state.prevStatus[cid];
    if (prev && prev !== status && state.probes[cid]) {
      const animate = (state.flipAt[cid] || 0) > performance.now();
      const prevMeta = GROUP_META[prev] || GROUP_META.PENDING;
      if (variant === "detail") {
        // Right-pane header: old stamp (struck, grey) -> arrow -> new stamp, both full size.
        return h(
          "div",
          { class: "status-cell flip-detail" },
          statusStamp(prev, "stamp-old"),
          ic("arrow-right", 18, "stamp-arrow"),
          statusStamp(status, animate ? "flip-anim" : "")
        );
      }
      // Table: new stamp at normal size, small struck-through "was CHECK" label above it.
      return h(
        "div",
        { class: "status-cell flip-cell" },
        h("span", { class: "stamp-was" }, "was " + prevMeta.stamp),
        statusStamp(status, animate ? "flip-anim" : "")
      );
    }
    return h("div", { class: "status-cell" }, statusStamp(status));
  }

  function probeLine(probe) {
    const method = probe.method || "none";
    const methodPath = method === "metrics" ? "/metrics"
      : method === "owner_login" ? "/rest/login"
      : method === "none" ? "no method"
      : "/" + method;
    let text = probe.version
      ? "probed live: " + probe.version + " via " + methodPath
      : "probed live: version not exposed via " + methodPath;
    if (probe.owner_setup_pending) text += " · owner account never created";
    return h("div", { class: "probe-line" }, ic("pulse", 15), h("span", null, text));
  }

  function buildRow(cid) {
    const status = clientStatus(cid);
    const main = mainProduct(cid);
    const fact = main ? factFor(cid, main.product) : null;
    const isFresh = state.fresh.has(cid);
    const isSelected = state.selectedId === cid;

    const row = h("div", {
      class: "row status-" + status + (isSelected ? " selected" : "") + (isFresh ? " fade-in" : ""),
      dataset: { cid: cid },
      onclick: function () { selectClient(cid); },
    });

    // Column 1: client mark, name, served model chip
    const name = clientName(cid);
    const letter = (name || "?").trim().charAt(0).toUpperCase() || "?";
    const mark = h("div", { class: "mark", "aria-hidden": "true" }, letter);
    const servedModel = fact && fact.served_model ? shortModel(fact.served_model) : "";
    const nameNode = h(
      "div",
      { class: "client-name" + (hasRealName(cid) ? "" : " client-id-name"), title: name },
      name
    );
    const clientText = h("div", { class: "client-text" }, nameNode, servedModel ? h("span", { class: "model-chip" }, servedModel) : null);
    row.appendChild(h("div", { class: "cell c-client" }, mark, clientText));

    // Column 2: product & version, evidence quote, patched line, probe line
    const products = productsFor(cid);
    const prodLabel = main ? productName(main.product) : "—";
    const verText = main && main.version ? " " + main.version : main ? " version unknown" : "";
    const evidence = (fact && Array.isArray(fact.evidence)) ? fact.evidence : [];
    const firstEv = evidence[0];
    const quoteTip = firstEv ? "“" + (firstEv.quote || "") + "” — " + (firstEv.doc_id || "") : "";
    const quoteBtn = firstEv
      ? (function () {
          const quoteSvg = ic("quote-mark", 14);
          quoteSvg.removeAttribute("aria-hidden");
          quoteSvg.setAttribute("role", "img");
          quoteSvg.setAttribute("aria-label", "evidence");
          return h(
            "button",
            {
              class: "quote-btn",
              type: "button",
              "aria-label": "Evidence quote",
              onclick: function (e) { e.stopPropagation(); selectClient(cid); },
            },
            quoteSvg
          );
        })()
      : null;
    const extraChip = products.length > 1
      ? h("span", { class: "chip-plus" }, "+" + (products.length - 1))
      : null;
    const prodLine = h(
      "div",
      { class: "prod-line" + (quoteTip ? " has-tip" : ""), dataset: quoteTip ? { tip: quoteTip } : null },
      h("span", { class: "prod-name" }, prodLabel + verText),
      quoteBtn,
      extraChip
    );
    const col2 = h("div", { class: "cell c-product" }, prodLine);
    if (main && main.version == null) {
      if (status !== "PENDING") {
        col2.appendChild(h("div", { class: "row-sub" }, h("span", { class: "pill pill-amber" }, "Unknown")));
      }
    } else if (main && main.fixed_in) {
      col2.appendChild(h("div", { class: "row-sub" }, "→ patched in " + main.fixed_in));
    } else if (main && status === "NOT_AFFECTED") {
      col2.appendChild(h("div", { class: "row-sub" }, "→ up to date"));
    } else if (main && status === "VENDOR_MANAGED") {
      col2.appendChild(h("div", { class: "row-sub" }, "→ vendor patches"));
    } else if (main && status === "AFFECTED") {
      col2.appendChild(h("div", { class: "row-sub" }, "→ no fix listed"));
    }
    if (state.probes[cid]) col2.appendChild(probeLine(state.probes[cid]));
    row.appendChild(col2);

    // Column 3: hosting on its own line; user count and exploitability share the sub-line.
    const host = main ? (main.host_label || HOSTING_LABEL[main.hosting] || "Unknown") : "—";
    const users = usersFromExposure(fact && fact.exposure);
    const col3 = h(
      "div",
      { class: "cell c-host" },
      h("div", { class: "host-line", title: host }, h("span", { class: "host-name", title: host }, host))
    );
    const subKids = [];
    if (users) subKids.push(h("span", { class: "host-users", title: users }, users));
    let expTitle = "";
    if (status === "AFFECTED" && main) {
      if (state.provisional[cid]) {
        expTitle = "reading advisories…";
        subKids.push(h("span", { class: "host-exp" }, expTitle));
      } else {
        const info = exploitInfo(cid, main.product);
        if (info) {
          const full = info.fullReason || info.reason || "";
          expTitle = info.level + (full ? " · " + full : "");
          subKids.push(
            h(
              "span",
              { class: "host-exp", title: expTitle },
              h("span", { class: "exp-level exp-" + info.level }, info.level),
              info.reason ? " · " + info.reason : ""
            )
          );
        }
      }
    }
    if (subKids.length) {
      // On wide screens the sub-line is the exploitability line only; the users suffix appears under 1500px.
      const subClass = "row-sub exp-line host-sub" + (expTitle ? "" : " host-sub-users-only");
      const subTitle = expTitle || users;
      col3.appendChild(h("div", { class: subClass, title: subTitle }, subKids));
    }
    row.appendChild(col3);

    // Column 4: users
    row.appendChild(h("div", { class: "cell c-users" }, users || "—"));

    // Column 5: status stamp
    row.appendChild(h("div", { class: "cell c-status" }, statusCell(cid, status)));

    return row;
  }

  function renderTable() {
    const body = el.tableBody;
    body.replaceChildren();

    if (!state.knownClients.size && !allFacts().length) {
      const msg = state.running
        ? "Reading 60 client folders…"
        : "Press Run roll call to read 60 client folders";
      body.appendChild(h("div", { class: "empty-state" }, msg));
      return;
    }

    for (const key of GROUP_KEYS) {
      const meta = GROUP_META[key];
      const items = state.clientOrder.filter(function (cid) {
        return clientStatus(cid) === key && matchesFilter(cid, key);
      });
      items.sort(function (a, b) {
        return compareClientsInGroup(a, b, key);
      });
      if (!items.length) continue;

      const gstate = state.groups[key] || (state.groups[key] = { collapsed: false, showAll: false });
      const total = items.length;
      const defaultCount = meta.def;
      // Rows changed by a live probe stay visible even when the group is collapsed or truncated.
      const pinned = items.filter(changedByProbe);
      const pinnedSet = new Set(pinned);
      const rest = items.filter(function (cid) { return !pinnedSet.has(cid); });
      const restSlots = Math.max(0, defaultCount - pinned.length);
      let restShown = 0;
      const visible = items.filter(function (cid) {
        if (pinnedSet.has(cid)) return true;
        if (gstate.collapsed) return false;
        if (gstate.showAll) {
          restShown += 1;
          return true;
        }
        if (restShown < restSlots) {
          restShown += 1;
          return true;
        }
        return false;
      });
      const hiddenCount = gstate.collapsed ? rest.length : Math.max(0, rest.length - restShown);

      const head = h("div", { class: "group-head group-" + meta.color });
      const chevBtn = h(
        "button",
        {
          class: "group-chev",
          type: "button",
          "aria-label": gstate.collapsed ? "Expand group" : "Collapse group",
          onclick: function (e) {
            e.stopPropagation();
            gstate.collapsed = !gstate.collapsed;
            scheduleRender();
          },
        },
        ic(gstate.collapsed ? "chevron-right" : "chevron-down", 16)
      );
      head.appendChild(chevBtn);
      head.appendChild(h("span", { class: "group-icon" }, ic(meta.icon, 17)));
      head.appendChild(h("span", { class: "group-label" }, meta.label));
      head.appendChild(h("span", { class: "group-count" }, String(total)));
      if (rest.length > 0 && (gstate.showAll || hiddenCount > 0)) {
        const moreLabel = gstate.showAll
          ? "Show fewer"
          : "Show " + hiddenCount + " more";
        head.appendChild(
          h(
            "button",
            {
              class: "more-link group-more",
              type: "button",
              onclick: function (e) {
                e.stopPropagation();
                if (gstate.showAll) {
                  gstate.showAll = false;
                } else {
                  gstate.showAll = true;
                  gstate.collapsed = false;
                }
                scheduleRender();
              },
            },
            h("span", null, moreLabel),
            ic(gstate.showAll ? "chevron-up" : "chevron-down", 15)
          )
        );
      }
      head.addEventListener("click", function () {
        gstate.collapsed = !gstate.collapsed;
        scheduleRender();
      });
      body.appendChild(head);

      for (const cid of visible) body.appendChild(buildRow(cid));
    }

    // Rejected facts, struck through at the very bottom.
    const rejected = allFacts().filter(function (f) { return f.verified === false; });
    for (const f of rejected) {
      const cname = clientName(f.client_id);
      const text = cname + "  " + productName(f.product) + " · " + (f.version || "unknown") +
        " — rejected: " + (f.rejected_reason || "not verified");
      body.appendChild(h("div", { class: "rejected-row" }, h("span", null, text)));
    }

    if (state.filterStatus || state.search.trim()) {
      const anyVisible = state.clientOrder.some(function (cid) {
        return matchesFilter(cid, clientStatus(cid));
      });
      if (!anyVisible) {
        body.appendChild(h("div", { class: "empty-state small" }, "No clients match this filter."));
      }
    }

    state.fresh.clear();
  }

  /* ---------- right pane ---------- */

  function pickEvidence(evidence, matcher, used) {
    for (let i = 0; i < evidence.length; i += 1) {
      if (used.has(i)) continue;
      const quote = String(evidence[i].quote || "");
      if (matcher(quote)) {
        used.add(i);
        return evidence[i];
      }
    }
    return null;
  }

  function evidenceQuote(ev) {
    if (!ev) return null;
    return h(
      "div",
      { class: "ev-quote", dataset: { tip: ev.doc_id || "" } },
      ic("doc", 15),
      h("span", null, "“" + (ev.quote || "") + "”")
    );
  }

  function renderFactBlock(fact) {
    const evidence = Array.isArray(fact.evidence) ? fact.evidence : [];
    const used = new Set();
    const cid = fact.client_id;
    const pr = rollupProduct(cid, fact.product);
    const probed = !!(pr && pr.version_source === "live probe");
    const probe = probed ? probeFor(cid, fact.product) : null;
    const shownVersion = probed && pr && pr.version ? pr.version : fact.version;
    const version = fact.version;
    let productEv = null;
    if (version && !probe) {
      productEv = pickEvidence(
        evidence,
        function (q) { return q.indexOf(String(version)) !== -1; },
        used
      );
    }
    if (!productEv && evidence.length && !probe) {
      productEv = pickEvidence(evidence, function () { return true; }, used);
    }
    const hostLabel = fact.host_label || "";
    let hostingEv = pickEvidence(
      evidence,
      function (q) {
        const lq = q.toLowerCase();
        if (hostLabel && lq.indexOf(hostLabel.toLowerCase()) !== -1) return true;
        return /host|hetzner|zeabur|vps|cloud|server|box|droplet|mac mini|deploy|domain|behind their vpn/.test(lq);
      },
      used
    );
    if (!hostingEv) hostingEv = pickEvidence(evidence, function () { return true; }, used);
    let accessEv = pickEvidence(
      evidence,
      function (q) {
        return /log ?in|logs in|user|people|account|owner|admin|seat|vpn|public|webhook|exposed|edit/.test(q.toLowerCase());
      },
      used
    );
    if (!accessEv) accessEv = pickEvidence(evidence, function () { return true; }, used);

    const model = fact.served_model ? shortModel(fact.served_model) : "";
    const chip = model ? h("span", { class: "model-chip" }, model) : h("span", null);

    const probeChip = probe
      ? h(
          "span",
          { class: "probe-chip" },
          ic("pulse", 13),
          h("span", null, "live probe · " + probeMethodLabel(probe))
        )
      : null;

    let probeEvidence = null;
    if (probe) {
      const path = probeEvidencePath(probe);
      const snippet = probe.snippet ? String(probe.snippet) : "";
      probeEvidence = h(
        "div",
        { class: "ev-quote probe-ev" },
        ic("pulse", 15),
        h(
          "span",
          { class: "probe-ev-text" },
          path ? h("span", { class: "probe-ev-path" }, path) : null,
          snippet ? h("span", { class: "probe-ev-snippet" }, snippet) : null
        )
      );
    }

    const rows = [
      {
        label: "Product",
        value: productName(fact.product) + (shownVersion ? " " + shownVersion : " version unknown"),
        ev: probe ? null : productEv,
        chip: probeChip,
        probeEvidence: probeEvidence,
      },
      {
        label: "Hosting",
        value: fact.host_label || HOSTING_LABEL[fact.hosting] || "Unknown",
        ev: hostingEv,
      },
      {
        label: "Access",
        value: usersFromExposure(fact.exposure) || "not stated",
        ev: accessEv,
      },
    ];

    const block = h("div", { class: "fact-block" });
    for (const r of rows) {
      block.appendChild(
        h(
          "div",
          { class: "fact-row" },
          h("span", { class: "fact-label" }, r.label),
          h("span", { class: "fact-value", title: r.value }, r.value),
          r.chip || chip.cloneNode(true)
        )
      );
      if (r.probeEvidence) {
        block.appendChild(r.probeEvidence);
      } else {
        const q = evidenceQuote(r.ev);
        if (q) block.appendChild(q);
      }
    }
    return block;
  }

  function ghsaUrl(id) {
    return "https://github.com/advisories/" + encodeURIComponent(id);
  }

  function renderRisk(cid, status, main) {
    const wrap = h("div", { class: "risk" });
    if (status === "AFFECTED" && main) {
      if (state.provisional[cid]) {
        wrap.appendChild(h("div", { class: "detail-muted" }, "Reading advisories…"));
        return wrap;
      }
      const info = exploitInfo(cid, main.product) || { level: main.exploitability || "UNKNOWN", fullReason: "" };
      wrap.appendChild(
        h(
          "div",
          { class: "risk-head" },
          h("span", { class: "exp-pill exp-pill-" + info.level }, info.level),
          h("span", { class: "risk-reason" }, info.fullReason || "Affected by the current advisories")
        )
      );
      const worst = worstAdvisory(cid, main.product);
      if (worst && worst.probe) {
        wrap.appendChild(
          h(
            "div",
            { class: "risk-cond" },
            h("div", { class: "risk-cond-label" }, "Advisory condition"),
            h(
              "div",
              { class: "cond-quote" },
              "Live probe: /rest/settings → showSetupOnFirstLoad = true (owner account never created)"
            )
          )
        );
      } else {
        const ghsaId = worst && worst.ghsaId ? worst.ghsaId : null;
        const cond = ghsaId ? state.conditions[ghsaId] : null;
        if (cond || ghsaId) {
          wrap.appendChild(
            h(
              "div",
              { class: "risk-cond" },
              h("div", { class: "risk-cond-label" }, "Advisory condition"),
              cond && cond.one_liner
                ? h("div", { class: "cond-oneliner" }, cond.one_liner)
                : null,
              cond && cond.verified !== false && cond.quote
                ? h("div", { class: "cond-quote" }, "“" + cond.quote + "”")
                : null,
              ghsaId
                ? h(
                    "div",
                    { class: "cond-ghsa" },
                    h(
                      "a",
                      { class: "ghsa-link", href: ghsaUrl(ghsaId), target: "_blank", rel: "noopener noreferrer" },
                      ghsaId
                    )
                  )
                : null
            )
          );
        }
      }
      const affecting = Array.isArray(main.affecting_advisories) ? main.affecting_advisories : [];
      if (affecting.length) {
        const LIMIT = 4;
        const expanded = !!state.ghsaExpanded[cid];
        const shown = expanded ? affecting : affecting.slice(0, LIMIT);
        const links = shown.map(function (id) {
          return h(
            "a",
            { class: "ghsa-link", href: ghsaUrl(id), target: "_blank", rel: "noopener noreferrer" },
            id
          );
        });
        if (affecting.length > LIMIT) {
          links.push(
            h(
              "button",
              {
                class: "more-link ghsa-more",
                type: "button",
                onclick: function (e) {
                  e.stopPropagation();
                  state.ghsaExpanded[cid] = true;
                  scheduleRender();
                },
              },
              "+" + (affecting.length - LIMIT) + " more"
            )
          );
        }
        wrap.appendChild(h("div", { class: "ghsa-links" }, links));
      }
      return wrap;
    }
    const reasons = (main && Array.isArray(main.reasons) && main.reasons.length) ? main.reasons : [];
    let mainReason = reasons[0] || GROUP_META[status].label;
    if (status === "CHECK_VERSION" && !reasons.length) mainReason = "Version not recorded — check it in the client's stack";
    if (status === "NOT_AFFECTED" && !reasons.length) mainReason = "No open advisories affect this stack";
    if (status === "VENDOR_MANAGED" && !reasons.length) mainReason = "The vendor patches this product";
    if (status === "PENDING") mainReason = "Reading the client folder…";
    wrap.appendChild(
      h(
        "div",
        { class: "risk-head" },
        h("span", { class: "status-pill status-pill-" + (GROUP_META[status] || GROUP_META.PENDING).color }, GROUP_META[status].label),
        h("span", { class: "risk-reason" }, capitalize(mainReason))
      )
    );
    return wrap;
  }

  function renderDetail() {
    const root = el.detailInner;
    root.replaceChildren();

    const cid = state.selectedId;
    if (!cid || !state.knownClients.has(cid)) {
      root.appendChild(
        h(
          "div",
          { class: "detail-empty" },
          ic("shield", 28),
          h("div", { class: "detail-empty-title" }, "No client selected"),
          h("div", { class: "detail-empty-sub" }, "Click a row in the register, or use the arrows, to see its registry facts, risk and draft note.")
        )
      );
      return;
    }

    const status = clientStatus(cid);
    const name = clientName(cid);
    const main = mainProduct(cid);
    const order = orderedClients(null);
    const idx = order.indexOf(cid);
    const prevId = idx > 0 ? order[idx - 1] : null;
    const nextId = idx >= 0 && idx < order.length - 1 ? order[idx + 1] : null;

    const nav = h(
      "div",
      { class: "detail-nav" },
      h(
        "button",
        {
          class: "icon-btn",
          type: "button",
          "aria-label": "Previous client",
          disabled: !prevId,
          onclick: function () { if (prevId) selectClient(prevId, true); },
        },
        ic("arrow-up", 16)
      ),
      h(
        "button",
        {
          class: "icon-btn",
          type: "button",
          "aria-label": "Next client",
          disabled: !nextId,
          onclick: function () { if (nextId) selectClient(nextId, true); },
        },
        ic("arrow-down", 16)
      ),
      h(
        "button",
        {
          class: "icon-btn",
          type: "button",
          "aria-label": "Clear selection",
          onclick: function () {
            state.selectedId = null;
            state.userPicked = true;
            state.userCleared = true;
            scheduleRender();
          },
        },
        ic("x", 16)
      )
    );

    const header = h(
      "div",
      { class: "detail-head" },
      h("h2", { class: "detail-name" }, name),
      nav
    );
    root.appendChild(header);

    // Status + product line
    const sub = h("div", { class: "detail-sub" }, statusCell(cid, status, "detail"));
    const subText = h("div", { class: "detail-sub-text" });
    if (main) {
      const label = productName(main.product) + (main.version ? " " + main.version : " version unknown");
      if (main.fixed_in) {
        subText.appendChild(h("span", { class: "sub-strong" }, label));
        subText.appendChild(h("span", { class: "sub-muted" }, " → patched in " + main.fixed_in));
      } else {
        subText.appendChild(h("span", { class: "sub-strong" }, label));
      }
    }
    sub.appendChild(subText);
    root.appendChild(sub);

    // Registry facts
    const facts = verifiedFacts(cid);
    const factsHead = h(
      "div",
      { class: "section-head detail-section-head" },
      ic("book", 18),
      h("h3", null, "Registry facts"),
      h(
        "button",
        {
          class: "link-btn",
          type: "button",
          onclick: function () { openNotes(cid); },
        },
        "View sources",
        ic("external", 14)
      )
    );
    root.appendChild(factsHead);
    if (!facts.length) {
      root.appendChild(h("div", { class: "detail-muted" }, "No verified facts for this client yet."));
    } else {
      for (const fact of facts) root.appendChild(renderFactBlock(fact));
    }

    // Client risk
    root.appendChild(
      h(
        "div",
        { class: "section-head detail-section-head" },
        ic("shield", 18),
        h("h3", null, "Client risk")
      )
    );
    root.appendChild(renderRisk(cid, status, main));

    // Client note
    const email = state.emails[cid] || null;
    const noteHead = h(
      "div",
      { class: "section-head detail-section-head" },
      ic("mail", 18),
      h("h3", null, "Client note"),
      h("span", { class: "pill pill-grey small" }, "Draft")
    );
    if (email) {
      const copyBtn = h(
        "button",
        { class: "btn-outline small", type: "button" },
        ic("copy", 15),
        h("span", null, "Copy draft")
      );
      copyBtn.addEventListener("click", function () { copyDraft(email, copyBtn); });
      noteHead.appendChild(copyBtn);
    }
    root.appendChild(noteHead);

    if (!email) {
      root.appendChild(
        h("div", { class: "detail-muted" }, "No draft yet — notes are written for affected and check-version clients.")
      );
      return;
    }

    const noteBox = h(
      "div",
      { class: "note-box" },
      h(
        "div",
        { class: "note-subject" },
        h("span", { class: "note-subject-label" }, "Subject"),
        h("span", { class: "note-subject-text" }, email.subject || "")
      ),
      h("div", { class: "note-body" }, email.body || "")
    );
    root.appendChild(noteBox);

    const foot = h("div", { class: "note-foot" });
    if (email.checked) {
      foot.appendChild(h("span", { class: "foot-ok" }, ic("check", 16), h("span", null, "every version matches the registry")));
    } else {
      const problems = Array.isArray(email.problems) && email.problems.length
        ? email.problems.join("; ")
        : "unverified numbers";
      foot.appendChild(h("span", { class: "foot-warn" }, ic("alert", 16), h("span", null, "needs review: " + problems)));
    }
    foot.appendChild(h("span", { class: "foot-lock" }, ic("lock", 15), h("span", null, "Nothing sent")));
    root.appendChild(foot);
  }

  async function copyDraft(email, btn) {
    const text = "Subject: " + (email.subject || "") + "\n\n" + (email.body || "");
    let ok = false;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        ok = true;
      }
    } catch (err) {
      ok = false;
    }
    if (!ok) {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand("copy"); ok = true; } catch (err) { ok = false; }
      ta.remove();
    }
    const label = btn.querySelector("span") || btn;
    label.textContent = ok ? "Copied" : "Copy failed";
    setTimeout(function () { label.textContent = "Copy draft"; }, 1600);
  }

  /* ---------- notes modal ---------- */

  function openNotes(cid) {
    if (!cid || !state.knownClients.has(cid)) return;
    state.modalClient = cid;
    renderModal();
    el.modal.hidden = false;
  }

  function closeModal() {
    el.modal.hidden = true;
    state.modalClient = null;
  }

  function renderModal() {
    const cid = state.modalClient;
    if (!cid) return;
    const name = clientName(cid);
    el.modalTitle.textContent = "Source notes — " + name;
    el.modalBody.replaceChildren();
    const docs = docsFor(cid);
    if (!docs.length) {
      el.modalBody.appendChild(h("div", { class: "detail-muted" }, "No documents recorded for this client yet."));
      return;
    }
    for (const doc of docs) {
      const block = h(
        "div",
        { class: "modal-doc" },
        h(
          "div",
          { class: "modal-doc-head" },
          ic(docIconName(doc.kind), 17),
          h("span", { class: "modal-doc-id" }, doc.doc_id),
          h("span", { class: "pill pill-grey small" }, doc.kind)
        )
      );
      if (doc.quotes.length) {
        for (const quote of doc.quotes) {
          block.appendChild(h("div", { class: "modal-quote" }, "“" + quote + "”"));
        }
      } else {
        block.appendChild(h("div", { class: "detail-muted" }, "No quoted text recorded."));
      }
      el.modalBody.appendChild(block);
    }
  }

  /* ---------- tooltip ---------- */

  let tipTarget = null;

  function showTip(text, x, y) {
    el.tooltip.textContent = text;
    el.tooltip.hidden = false;
    positionTip(x, y);
  }

  function positionTip(x, y) {
    const pad = 12;
    const w = el.tooltip.offsetWidth;
    const hgt = el.tooltip.offsetHeight;
    let left = x + 14;
    let top = y + 18;
    if (left + w > window.innerWidth - pad) left = Math.max(pad, x - w - 14);
    if (top + hgt > window.innerHeight - pad) top = Math.max(pad, y - hgt - 14);
    el.tooltip.style.left = left + "px";
    el.tooltip.style.top = top + "px";
  }

  function hideTip() {
    el.tooltip.hidden = true;
  }

  document.addEventListener("mouseover", function (e) {
    const target = e.target && e.target.closest ? e.target.closest("[data-tip]") : null;
    if (target && target.dataset.tip) {
      tipTarget = target;
      showTip(target.dataset.tip, e.clientX, e.clientY);
    }
  });
  document.addEventListener("mousemove", function (e) {
    if (tipTarget) positionTip(e.clientX, e.clientY);
  });
  document.addEventListener("mouseout", function (e) {
    if (!tipTarget) return;
    const to = e.relatedTarget;
    if (!to || !tipTarget.contains(to)) {
      tipTarget = null;
      hideTip();
    }
  });

  /* ---------- toasts ---------- */

  function showToast(message) {
    const toast = h("div", { class: "toast" }, message);
    el.toasts.appendChild(toast);
    setTimeout(function () {
      if (toast.parentNode) toast.parentNode.removeChild(toast);
    }, 6000);
  }

  /* ---------- selection ---------- */

  function selectClient(cid, keepScroll) {
    if (!cid) return;
    state.selectedId = cid;
    state.userPicked = true;
    state.userCleared = false;
    scheduleRender();
    if (keepScroll) el.detailInner.scrollTop = 0;
  }

  function ensureDefaultSelection() {
    if (state.userPicked || state.userCleared) return;
    // Default: the first row of the Affected group, in the order rows are shown.
    const order = orderedClients(null);
    let first = null;
    for (const cid of order) {
      if (clientStatus(cid) === "AFFECTED") {
        first = cid;
        break;
      }
    }
    state.selectedId = first;
  }

  /* ---------- render orchestration ---------- */

  let renderQueued = false;

  function scheduleRender() {
    if (renderQueued) return;
    renderQueued = true;
    requestAnimationFrame(function () {
      renderQueued = false;
      renderAll();
    });
  }

  function renderAll() {
    if (tipTarget && !document.body.contains(tipTarget)) {
      tipTarget = null;
      hideTip();
    }
    ensureDefaultSelection();
    updateRunButton();
    updateHeaderStats();
    updateCounters();
    renderRail();
    renderTable();
    renderDetail();
  }

  /* ---------- events ---------- */

  function resetState() {
    const keepSearch = state.search;
    const keepFilter = state.filterStatus;
    const keepAdvOpen = false;
    state = freshState();
    state.search = keepSearch;
    state.filterStatus = keepFilter;
    state.advOpen = keepAdvOpen;
    resetTimer();
    setReplay(false);
    closeSource();
    hideTip();
    tipTarget = null;
    updateFilterUi();
    updateRunButton();
    updateHeaderStats();
    updateCounters();
  }

  function closeSource() {
    if (source) {
      try { source.close(); } catch (err) { /* ignore */ }
      source = null;
    }
  }

  function applyEvent(ev) {
    if (!ev || typeof ev !== "object") return;
    if (typeof ev.seq === "number") {
      if (ev.seq <= state.lastSeq) return;
      state.lastSeq = ev.seq;
    }
    noteEventTime(ev);
    if (ev.replayed === true) setReplay(true);

    switch (ev.type) {
      case "agency": {
        if (Array.isArray(ev.clients)) {
          for (const c of ev.clients) {
            if (c && c.client_id && c.name) state.clientNames[c.client_id] = c.name;
          }
        }
        break;
      }
      case "advisories": {
        if (Array.isArray(ev.advisories)) {
          state.advisories = ev.advisories.map(function (a) {
            return {
              id: a.ghsa_id || a.id || "",
              product: a.product || "unknown",
              severity: String(a.severity || "unknown").toLowerCase(),
              published: a.published_at || a.published || null,
              summary: a.summary || "",
            };
          });
          state.advBatch = null;
        }
        break;
      }
      case "fact": {
        const fact = ev.fact || {};
        const cid = fact.client_id || ev.client_id;
        if (!cid) break;
        const product = fact.product || ev.product || "unknown";
        if (!state.factsByClient[cid]) state.factsByClient[cid] = {};
        state.factsByClient[cid][product] = fact;
        if (!state.knownClients.has(cid)) {
          state.knownClients.add(cid);
          state.clientOrder.push(cid);
          state.fresh.add(cid);
        }
        break;
      }
      case "rollup": {
        const r = ev.rollup || ev.client;
        if (!r || !r.client_id) break;
        const cid = r.client_id;
        const old = state.rollups[cid];
        if (old && old.status && old.status !== r.status && state.probes[cid]) {
          state.prevStatus[cid] = old.status;
          state.probeChanged.add(cid);
          state.flipAt[cid] = performance.now() + 900;
        }
        state.rollups[cid] = r;
        state.provisional[cid] = ev.provisional === true;
        if (!state.knownClients.has(cid)) {
          state.knownClients.add(cid);
          state.clientOrder.push(cid);
          state.fresh.add(cid);
        }
        break;
      }
      case "verdict": {
        const v = ev.verdict;
        if (!v || !v.client_id) break;
        if (!state.verdictsByClient[v.client_id]) state.verdictsByClient[v.client_id] = {};
        if (!state.verdictsByClient[v.client_id][v.product]) state.verdictsByClient[v.client_id][v.product] = [];
        const list = state.verdictsByClient[v.client_id][v.product];
        const at = list.findIndex(function (x) { return x.ghsa_id === v.ghsa_id; });
        if (at >= 0) list[at] = v;
        else list.push(v);
        break;
      }
      case "condition": {
        const cond = ev.condition;
        if (cond && cond.ghsa_id) state.conditions[cond.ghsa_id] = cond;
        break;
      }
      case "probe": {
        const probe = ev.probe || {};
        const host = ev.host || probe.host;
        if (!host) break;
        let cid = null;
        for (const clientId of Object.keys(state.factsByClient)) {
          const facts = state.factsByClient[clientId];
          for (const p of Object.keys(facts)) {
            if (facts[p] && facts[p].host_label === host) { cid = clientId; break; }
          }
          if (cid) break;
        }
        if (!cid) {
          for (const clientId of Object.keys(state.rollups)) {
            const products = state.rollups[clientId].products || [];
            if (products.some(function (p) { return p.host_label === host; })) { cid = clientId; break; }
          }
        }
        if (cid) state.probes[cid] = probe;
        break;
      }
      case "email": {
        const email = ev.email;
        if (!email) break;
        const cid = email.client_id || ev.client_id;
        if (cid) state.emails[cid] = email;
        break;
      }
      case "call": {
        const call = ev.call || {};
        state.calls += 1;
        state.cost += Number(call.cost_usd || 0);
        if (call.served_model) {
          const key = shortModel(call.served_model);
          state.models[key] = (state.models[key] || 0) + 1;
        }
        break;
      }
      case "error": {
        const where = ev.where ? ev.where + ": " : "";
        showToast(where + (ev.message || "error"));
        break;
      }
      case "done": {
        const wall = ev.summary && typeof ev.summary.wall_seconds === "number"
          ? ev.summary.wall_seconds
          : null;
        stopTimer();
        if (wall != null) {
          timerBaseT = wall;
          timerLastT = wall;
        }
        updateTimerDisplay();
        state.running = false;
        updateRunButton();
        closeSource();
        break;
      }
      default:
        break;
    }
    scheduleRender();
  }

  function applySnapshot(snap) {
    if (!snap || typeof snap !== "object") return;
    if (snap.mode === "replay") setReplay(true);

    if (Array.isArray(snap.clients)) {
      for (const c of snap.clients) {
        if (c && c.client_id && c.name) state.clientNames[c.client_id] = c.name;
      }
    }
    if (Array.isArray(snap.advisories)) {
      state.advisories = snap.advisories.map(function (a) {
        return {
          id: a.ghsa_id || a.id || "",
          product: a.product || "unknown",
          severity: String(a.severity || "unknown").toLowerCase(),
          published: a.published_at || a.published || null,
          summary: a.summary || "",
        };
      });
    }
    if (Array.isArray(snap.conditions)) {
      for (const cond of snap.conditions) {
        if (cond && cond.ghsa_id) state.conditions[cond.ghsa_id] = cond;
      }
    }
    if (Array.isArray(snap.facts)) {
      for (const fact of snap.facts) {
        if (!fact || !fact.client_id) continue;
        if (!state.factsByClient[fact.client_id]) state.factsByClient[fact.client_id] = {};
        state.factsByClient[fact.client_id][fact.product || "unknown"] = fact;
        if (!state.knownClients.has(fact.client_id)) {
          state.knownClients.add(fact.client_id);
          state.clientOrder.push(fact.client_id);
        }
      }
    }
    if (Array.isArray(snap.rollups)) {
      for (const raw of snap.rollups) {
        // The state endpoint may wrap the rollup under "client" or "rollup".
        const r = raw && (raw.rollup || raw.client) ? (raw.rollup || raw.client) : raw;
        if (!r || !r.client_id) continue;
        state.rollups[r.client_id] = r;
        if (!state.knownClients.has(r.client_id)) {
          state.knownClients.add(r.client_id);
          state.clientOrder.push(r.client_id);
        }
      }
    }
    // Reconstruct probe lines from rollups (the state snapshot does not store probe events).
    for (const cid of Object.keys(state.rollups)) {
      const products = state.rollups[cid].products || [];
      for (const p of products) {
        const reasons = Array.isArray(p.reasons) ? p.reasons : [];
        const isProbe = p.version_source === "live probe" || reasons.some(function (x) { return /live probe/i.test(x); });
        if (!isProbe) continue;
        const method = probeMethodFromReasons(reasons);
        const fact = factFor(cid, p.product);
        let evidenceUrl = null;
        let snippet = null;
        if (method === "metrics" && p.version) {
          evidenceUrl = "/metrics";
          const parts = String(p.version).split(".");
          if (parts.length >= 3) {
            snippet = 'n8n_version_info{version="v' + p.version + '",major="' + parts[0] +
              '",minor="' + parts[1] + '",patch="' + parts[2] + '"} 1';
          }
        } else if (method === "owner_login" && p.version) {
          evidenceUrl = "/rest/settings";
          snippet = '"versionCli":"' + p.version + '"';
        }
        state.probes[cid] = {
          host: p.host_label,
          version: p.version,
          method: method,
          owner_setup_pending: !!(fact && fact.exposure && fact.exposure.owner_setup_pending === true),
          evidence_url: evidenceUrl,
          snippet: snippet,
        };
        if (clientStatus(cid) !== "CHECK_VERSION") state.probeChanged.add(cid);
      }
    }
    if (Array.isArray(snap.emails)) {
      for (const email of snap.emails) {
        if (email && email.client_id) state.emails[email.client_id] = email;
      }
    }
    if (snap.calls && typeof snap.calls === "object") {
      state.calls = Number(snap.calls.count || 0);
      state.cost = Number(snap.calls.cost_usd || 0);
      const models = snap.calls.models || {};
      for (const key of Object.keys(models)) {
        const short = shortModel(key);
        state.models[short] = (state.models[short] || 0) + Number(models[key] || 0);
      }
    }
    stopTimer();
    let elapsed = 0;
    if (snap.summary && typeof snap.summary.wall_seconds === "number") elapsed = snap.summary.wall_seconds;
    else if (typeof snap.elapsed_s === "number") elapsed = snap.elapsed_s;
    timerLastT = elapsed;
    timerBaseT = elapsed;
    updateTimerDisplay();
    state.running = false;
    updateRunButton();
    renderAll();
  }

  /* ---------- run ---------- */

  async function startRun() {
    if (state.running) return;
    resetState();
    state.running = true;
    updateRunButton();
    scheduleRender();

    let info = null;
    try {
      const res = await fetch("/api/runs", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      if (!res.ok) {
        let detail = "";
        try { detail = (await res.json()).detail || ""; } catch (err) { detail = ""; }
        throw new Error("HTTP " + res.status + (detail ? ": " + detail : ""));
      }
      info = await res.json();
    } catch (err) {
      state.running = false;
      updateRunButton();
      showToast("Could not start run: " + (err && err.message ? err.message : String(err)));
      scheduleRender();
      return;
    }

    state.runId = info.run_id;
    if (info.mode === "replay") setReplay(true);
    connectEvents(info.run_id);
  }

  function connectEvents(runId) {
    closeSource();
    const src = new EventSource("/api/runs/" + encodeURIComponent(runId) + "/events");
    source = src;
    src.onmessage = function (message) {
      if (source !== src) return;
      let ev;
      try { ev = JSON.parse(message.data); } catch (err) { return; }
      applyEvent(ev);
    };
    src.onerror = function () {
      if (source !== src) return;
      if (src.readyState === EventSource.CLOSED) {
        if (state.running) {
          state.running = false;
          stopTimer();
          updateRunButton();
          scheduleRender();
        }
        closeSource();
      }
    };
  }

  /* ---------- controls ---------- */

  function updateFilterUi() {
    el.filterMenu.hidden = !state.filterOpen;
    el.filterMenu.replaceChildren(
      ...FILTER_OPTIONS.map(function (opt) {
        return h(
          "button",
          {
            class: "filter-option" + (state.filterStatus === opt.key ? " active" : ""),
            type: "button",
            onclick: function () {
              state.filterStatus = opt.key;
              state.filterOpen = false;
              updateFilterUi();
              scheduleRender();
            },
          },
          opt.label
        );
      })
    );
    el.filterBtn.classList.toggle("active", !!state.filterStatus);
    el.filterLabel.textContent = state.filterStatus
      ? (FILTER_OPTIONS.find(function (o) { return o.key === state.filterStatus; }) || {}).label || "Filter"
      : "Filter";
  }

  el.runBtn.addEventListener("click", startRun);

  function setRailOpen(open) {
    if (!el.rail || !el.railToggle) return;
    el.rail.classList.toggle("open", open);
    el.railToggle.setAttribute("aria-expanded", open ? "true" : "false");
  }

  if (el.railToggle) {
    el.railToggle.addEventListener("click", function (e) {
      e.stopPropagation();
      setRailOpen(!el.rail.classList.contains("open"));
    });
  }

  el.search.addEventListener("input", function () {
    state.search = el.search.value || "";
    scheduleRender();
  });

  el.filterBtn.addEventListener("click", function (e) {
    e.stopPropagation();
    state.filterOpen = !state.filterOpen;
    if (state.filterOpen) state.advOpen = false;
    updateFilterUi();
    scheduleRender();
  });

  el.advSelector.addEventListener("click", function (e) {
    e.stopPropagation();
    if (el.advSelector.disabled) return;
    state.advOpen = !state.advOpen;
    if (state.advOpen) state.filterOpen = false;
    updateFilterUi();
    scheduleRender();
  });

  el.viewNotes.addEventListener("click", function () {
    if (state.selectedId) openNotes(state.selectedId);
  });

  el.modalClose.addEventListener("click", closeModal);
  el.modal.addEventListener("click", function (e) {
    if (e.target === el.modal) closeModal();
  });

  document.addEventListener("click", function (e) {
    const target = e.target && e.target.closest ? e.target : null;
    let changed = false;
    if (state.advOpen && !(target && target.closest(".adv-select-wrap"))) {
      state.advOpen = false;
      changed = true;
    }
    if (state.filterOpen && !(target && target.closest(".filter-wrap"))) {
      state.filterOpen = false;
      updateFilterUi();
    }
    if (changed) scheduleRender();
    if (el.rail && el.rail.classList.contains("open") && !(target && target.closest(".rail, #rail-toggle"))) {
      setRailOpen(false);
    }
  });

  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") {
      if (!el.modal.hidden) {
        closeModal();
        return;
      }
      if (el.rail && el.rail.classList.contains("open")) {
        setRailOpen(false);
        return;
      }
      if (state.advOpen || state.filterOpen) {
        state.advOpen = false;
        state.filterOpen = false;
        updateFilterUi();
        scheduleRender();
      }
    }
  });

  /* ---------- boot ---------- */

  async function boot() {
    window.Icons.initIcons(document);
    updateFilterUi();
    updateRunButton();
    updateHeaderStats();
    if (window.matchMedia) {
      const mq = window.matchMedia("(max-width: 1500px)");
      const onMq = function () { updateHeaderStats(); };
      if (mq.addEventListener) mq.addEventListener("change", onMq);
      else if (mq.addListener) mq.addListener(onMq);
    }
    updateCounters();
    renderAll();

    try {
      const healthRes = await fetch("/api/health");
      if (healthRes.ok) await healthRes.json();
    } catch (err) { /* offline is fine */ }

    let latest = null;
    try {
      const res = await fetch("/api/runs/latest");
      if (res.ok) {
        const data = await res.json();
        // No runs yet: the endpoint answers 200 with {"run_id": null}.
        if (data && typeof data.run_id === "string" && data.run_id) latest = data;
      }
    } catch (err) { latest = null; }
    if (!latest) return;

    let snap = null;
    try {
      const res = await fetch("/api/runs/" + encodeURIComponent(latest.run_id));
      if (res.ok) snap = await res.json();
    } catch (err) { snap = null; }
    if (!snap) return;

    if (snap.status === "running") {
      resetState();
      state.running = true;
      state.runId = latest.run_id;
      if (snap.mode === "replay") setReplay(true);
      updateRunButton();
      scheduleRender();
      connectEvents(latest.run_id);
    } else {
      resetState();
      state.runId = latest.run_id;
      applySnapshot(snap);
    }
  }

  boot();
})();
