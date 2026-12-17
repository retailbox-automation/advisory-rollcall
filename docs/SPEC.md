# Rollcall — product spec (v1, 2026-12-17)

When a security advisory drops, **Rollcall takes the roll call of an agency's clients**: who runs the affected
product, on which version, where it is hosted, and whether the hole is reachable there. It reads the messy notes
the agency already has (meeting notes, email threads, invoices, compose files), turns them into a stack registry
with a verbatim quote behind every fact, matches the registry against the vendor's own security advisories, and
drafts the note to each affected client. It never sends anything.

All LLM work runs on **Fireworks Nexus Auto** (`model="auto"`, open-weight models only). Every call records the
model that actually served it.

## Who it is for
A small automation agency (5–20 people) that self-hosts tools such as n8n, Flowise, Directus, NocoDB, Budibase and
Langflow for 30–400 clients. Today, when a vendor publishes advisories, someone spends hours asking "which of our
clients is on this, and on what version?" — and for most clients nobody wrote the version down.

## Why not Dependabot / npm audit
1. The agency's clients are not repositories. The stack lives in notes and emails, not in a lockfile.
2. Vendor advisories often land in the vendor's **repository advisories** weeks before the global GitHub
   Advisory Database (e.g. n8n's eight advisories of 2026-12-10 were in `n8n-io/n8n` but not in the global DB on
   2026-12-17). Rollcall reads the vendor repository advisories directly.
3. Ranges are per release line (backports): `< 2.42.1 | < 2.41.4 | < 1.123.83`. A naive "any range matches"
   check marks a patched 2.41.5 as vulnerable. Rollcall is backport-aware.

## Architecture (Python 3.12, package `rollcall/`)

```
rollcall/
  models.py       pydantic v2 models shared by everything (contract below — do not rename fields)
  catalog.py      PRODUCTS: the tracked products (key, display name, aliases, repo, packages)
  versions.py     version parsing + backport-aware vulnerability check (pure, no I/O)
  advisories.py   fetch vendor repository advisories from GitHub, normalise, cache, stale fallback, snapshot mode
  store.py        SQLite persistence (runs, facts, advisories, conditions, verdicts, calls, emails)
  nexus.py        Fireworks Nexus client: JSON calls, retries, served-model + cost capture, FakeNexus for tests
  synth.py        deterministic synthetic agency generator with ground truth
  extract.py      LLM extraction of the stack registry + verbatim-evidence verification
  conditions.py   LLM reading of an advisory: preconditions (login needed? privilege? feature?) with verified quote
  verdict.py      deterministic verdict + exploitability rules
  probe.py        n8n version/exposure probe — ONLY for allow-listed hosts the agency owns
  emails.py       LLM draft of the client note + number check against the facts
  savings.py      Nexus usageSavings:query client
  pipeline.py     async run orchestration with progress events
  app.py          FastAPI app + SSE stream + static UI (rollcall/static/)
  cli.py          `python -m rollcall <synth|fetch|run|eval|serve|probe>`
eval/             extraction eval vs ground truth
demo/             docker-compose with three real n8n containers for the live probe
data/agency/      the generated synthetic agency (committed)
data/advisories-snapshot/   real vendor advisories, fetched 2026-12-17 (offline / reproducible mode)
tests/            pytest
```

Dependencies (keep it small): `fastapi`, `uvicorn`, `httpx`, `pydantic>=2`. Dev: `pytest`, `pytest-asyncio`.
Use `uv` (`uv sync`, `uv run pytest`). No other runtime deps without a reason written in docs/ENGINEERING.md.

## Contract: `rollcall/models.py`

```python
Severity = Literal["low", "medium", "high", "critical", "unknown"]
Hosting = Literal["ours", "client", "vendor_cloud", "unknown"]
VersionKind = Literal["exact", "docker_tag", "approximate", "unknown"]
YesNoUnknown = Literal["yes", "no", "unknown"]

class Product(BaseModel):
    key: str                 # "n8n"
    name: str                # "n8n"
    aliases: list[str]       # ["n8n", "n8n.io", "n8nio/n8n"]
    repo: str                # "n8n-io/n8n"
    packages: list[str]      # ["n8n", "n8nio/n8n"]

class Doc(BaseModel):
    doc_id: str              # file name, e.g. "2026-11-03_email.txt"
    date: date | None        # from the file name prefix YYYY-MM-DD, else None
    kind: str                # "notes" | "email" | "invoice" | "compose" | "chat" | "other"
    text: str

class Client(BaseModel):
    client_id: str           # "c017"
    name: str                # fictional
    docs: list[Doc]

class Evidence(BaseModel):
    doc_id: str
    quote: str               # must appear verbatim (whitespace/case-normalised) in that doc

class Exposure(BaseModel):
    internet_exposed: bool | None = None     # public URL vs VPN/internal
    user_count: int | None = None            # people with a login
    owner_setup_pending: bool | None = None  # n8n owner account never created (anyone can claim it)

class StackFact(BaseModel):
    client_id: str
    product: str             # catalog key
    version: str | None      # normalised "2.41.5" (no "v"); None if not stated
    version_kind: VersionKind
    hosting: Hosting
    host_label: str | None = None    # "our Hetzner box", "n8n-a.brightline.test"
    exposure: Exposure = Exposure()
    evidence: list[Evidence]
    verified: bool = False
    rejected_reason: str | None = None
    served_model: str | None = None

class AffectedRange(BaseModel):
    package: str
    ecosystem: str
    vulnerable_version_range: str | None   # "< 2.50.9", ">= 2.0.0, < 2.8.4"
    patched_versions: str | None           # ">= 2.50.9"

class Advisory(BaseModel):
    ghsa_id: str
    cve_id: str | None
    product: str             # catalog key
    severity: Severity
    cvss_score: float | None
    summary: str
    description: str
    published_at: datetime
    updated_at: datetime
    url: str
    ranges: list[AffectedRange]

class Conditions(BaseModel):
    ghsa_id: str
    requires_login: YesNoUnknown
    min_role: Literal["none", "member", "admin", "unknown"]
    requires_feature: str | None     # "n8n Assistant browser tools", None if any install
    one_liner: str                   # plain-English, <= 160 chars
    quote: str                       # verbatim sentence from the advisory supporting requires_login/min_role
    verified: bool = False
    served_model: str | None = None

Status = Literal["AFFECTED", "CHECK_VERSION", "NOT_AFFECTED", "VENDOR_MANAGED"]
Exploitability = Literal["HIGH", "MEDIUM", "LOW", "UNKNOWN"]

class Verdict(BaseModel):
    client_id: str
    product: str
    ghsa_id: str
    status: Status
    exploitability: Exploitability
    version: str | None
    fixed_in: str | None
    reasons: list[str]               # short human-readable reasons, each traceable to a fact/condition
    probe: dict | None = None        # probe result when the version came from a live probe

class CallRecord(BaseModel):
    call_id: str
    run_id: str | None
    purpose: str                     # "extract" | "conditions" | "email"
    client_id: str | None = None
    ghsa_id: str | None = None
    served_model: str | None
    latency_ms: int
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_usd: float = 0.0
    attempts: int = 1
    status: Literal["ok", "error"]
    error: str | None = None
    created_at: datetime

class EmailDraft(BaseModel):
    client_id: str
    subject: str
    body: str
    checked: bool                    # every version / GHSA id in the body exists in facts/advisories
    problems: list[str] = []
    served_model: str | None = None
```

## `catalog.py`
| key | name | repo | packages | aliases |
|---|---|---|---|---|
| n8n | n8n | n8n-io/n8n | n8n, n8nio/n8n | n8n, n8n.io, n8nio/n8n |
| flowise | Flowise | FlowiseAI/Flowise | flowise | flowise, flowiseai |
| directus | Directus | directus/directus | directus, @directus/api | directus |
| nocodb | NocoDB | nocodb/nocodb | nocodb | nocodb, noco db |
| budibase | Budibase | Budibase/budibase | @budibase/server, budibase/budibase | budibase |
| langflow | Langflow | langflow-ai/langflow | langflow | langflow |

## `versions.py` (pure functions, 100 % unit-tested)
- `parse_version(s) -> Version | None`: accepts `2.41.5`, `v2.41.5`, `2.41`, `2`, `1.0.0-beta.1`. `Version` is
  comparable (semver order, pre-release < release). Missing parts become 0 but `Version.partial=True`.
- `parse_constraints(range_str) -> list[(op, Version)]`: comma-separated AND of `<`, `<=`, `>`, `>=`, `=`
  (spaces optional). `None`/empty → no constraint.
- `in_range(v, range_str) -> bool`.
- `patched_floor(patched_versions) -> Version | None`: `">= 2.50.9"` → 2.50.9.
- `check(version_str, ranges: list[AffectedRange]) -> CheckResult(vulnerable: bool | None, fixed_in: str | None, rule: str)`:
  1. version unparseable → `vulnerable=None`, rule `"unparseable"`.
  2. not inside ANY range → `False`, rule `"outside all ranges"`.
  3. inside at least one range: collect every patched floor P across all ranges of the advisory. If some
     `p in P` has the same `(major, minor)` as the version and `version >= p` → `False`, rule
     `"patched on its release line (backport p)"`.
  4. otherwise `True`; `fixed_in` = smallest `p in P` with `p > version` preferring the same `(major, minor)`
     line, else the smallest greater one; `None` when no patch exists.
  - partial versions (`2.41`): if the answer differs between `x.y.0` and `x.y.999` → `vulnerable=None`, rule
    `"partial version, ambiguous"`.
  Required test cases (n8n GHSA-2hp6-wg77-qcr7 ranges `<1.123.83`, `<2.42.1`, `<2.41.4`):
  2.41.5 → False (backport) · 2.41.3 → True fixed 2.41.4 · 2.42.0 → True fixed 2.42.1 · 2.43.0 → False ·
  1.123.90 → False · 1.122.0 → True fixed 1.123.83 · `2.41` → None.

## `advisories.py`
- `fetch_product(product, *, token=None, client=None, timeout=20) -> list[Advisory]`:
  `GET https://api.github.com/repos/{repo}/security-advisories?state=published&per_page=100&sort=published&direction=desc`,
  headers `Accept: application/vnd.github+json`, `X-GitHub-Api-Version: 2022-11-28`, optional
  `Authorization: Bearer <GITHUB_TOKEN>`. Map `vulnerabilities[]` → `ranges` (keep every package).
  `severity` missing → `"unknown"`. Skip withdrawn ones.
- `load_snapshot(product_key, dir="data/advisories-snapshot")` reads the same JSON shape from disk.
- `get_advisories(products, *, since: date | None, mode: "live"|"snapshot", cache_dir) -> FeedResult`
  with `advisories`, `stale: bool`, `errors: list[str]`, `source` per product. Live mode writes a cache file
  per product; on any network/HTTP error (incl. 403 rate limit) it falls back to the cache, then to the
  snapshot, and marks `stale=True` with the reason. Never raises for one bad product.

## `nexus.py`
- `NexusClient(api_key, base_url="https://api.fireworks.ai/inference/v1", model="auto", timeout=90,
  max_attempts=4, on_call=None)`.
- `async chat_json(messages, *, purpose, client_id=None, ghsa_id=None, end_user_id=None, session_id=None,
  max_tokens=3000) -> tuple[dict, CallRecord]`:
  - POST `/chat/completions` with `{"model", "messages", "max_tokens", "temperature": 0,
    "response_format": {"type": "json_object"}}`.
  - Headers: `Authorization: Bearer <key>`, `x-fireworks-end-user-id: <end_user_id>` (opaque, never a name),
    `x-fireworks-session-id: <session_id>`.
  - Retry on 408/409/429/5xx and transport errors: exponential backoff with jitter, honour `Retry-After`.
  - JSON: strip ```json fences, parse; on failure ONE repair attempt (append the bad answer + "Return only valid
    JSON."). Still bad → raise `NexusJSONError` with the CallRecord.
  - `served_model` = response header `x-firerouter-served-model`, else body `model`.
  - `cost_usd` = `usage.cost` when present. Tokens from `usage`.
  - Every call (ok or error) produces a CallRecord and is passed to `on_call` (sync or async callable).
- `FakeNexus` with the same interface for tests: returns queued/scripted dicts, records CallRecords with
  `served_model="fake"`.
- The API key comes from env `FIREWORKS_API_KEY` (or `ROLLCALL_FIREWORKS_KEY_FILE` pointing to a file). Never log it.

## `synth.py` — synthetic agency (deterministic, seed 1712)
Fictional agency **"Harbor & Pine Automation"** with **60 clients** (fictional small businesses; no real names).
Output: `data/agency/<client_id>_<slug>/` with 2–4 docs named `YYYY-MM-DD_<kind>.txt`, plus
`data/agency/ground_truth.json`: `{client_id: {"name", "facts": [StackFact-like dicts without evidence],
"decoys": [product keys that are mentioned but NOT in the stack]}}`.
Messiness the generator must produce (each pattern ≥ 5 times across the agency):
- exact version in prose ("bumped their n8n to 2.41.5 on Tuesday"), with/without "v";
- docker tag in a compose/infra snippet (`image: n8nio/n8n:2.38.1`);
- approximate ("still on some 1.x build", "2.4x-ish") → version None, kind approximate;
- implied/unknown ("we updated n8n in September") → version None, kind unknown;
- conflicting dates: an older doc says 2.30.0, a newer doc says 2.49.7 → ground truth = newest;
- decoys: "they asked about Flowise but we went with n8n", "migrated off Zapier" → decoy, not a fact;
- hosting: ours ("our Hetzner box", "our Zeabur project"), client ("their own VPS"), vendor cloud ("n8n Cloud");
- exposure: "only Dana logs in" (1 user), "4 people edit workflows", "behind their VPN" (not exposed),
  "public webhook URL" (exposed), "we never finished the owner setup" (owner_setup_pending).
- typos, abbreviations, mixed case, signatures, quoted replies — realistic, not tidy.
Distribution: ~36 n8n, ~10 Flowise, ~8 Directus, ~6 NocoDB, ~5 Budibase, ~5 Langflow (clients may run 1–3
products). Pick n8n versions so that against the real 2026-12-10 n8n advisories the mix is roughly: 12 affected,
8 patched (incl. ≥3 backport-patched like 2.41.5), 10 version unknown, 3 vendor cloud.
Three special clients (c058–c060) are hosted on **our** demo boxes `n8n-a.harborpine.test`,
`n8n-b.harborpine.test`, `n8n-c.harborpine.test` with version unknown — the live probe resolves them.
Everything deterministic: same seed → byte-identical files.

## `extract.py`
- One LLM call per client (all its docs, each prefixed `=== DOC <doc_id> (date) ===`). Prompt asks for
  `{"facts": [...]}` per the StackFact shape (without client_id/verified/served_model) and lists the catalog
  keys + aliases. Instructions: only products from the catalog; ignore decoys/plans/past products; newest doc
  wins on conflicts; version only if literally written; every fact needs ≥1 evidence quote copied verbatim.
- `verify(fact, client)`: a quote counts if its normalised text (lowercase, collapse whitespace, strip
  quotes/backticks) is a substring of the normalised doc. Fact is **rejected** (kept, `verified=False`,
  `rejected_reason`) when: no verified quote mentions the product (any alias); or a version is given but no
  verified quote contains it (then: drop the version → `version=None`, `version_kind="unknown"`, keep the fact,
  reason `"version not in evidence"`). Unknown product keys → rejected.
- Conflicts: if two verified facts for the same product, keep the one whose evidence doc is newest.

## `conditions.py`
One LLM call per advisory that matters to at least one client. Output `Conditions`. `quote` must be a verbatim
sentence of the advisory description (normalised substring) → `verified`. Cache by `(ghsa_id, updated_at)` in the
store. If the quote fails, keep fields but `verified=False` and treat `requires_login` as `"unknown"`.

## `verdict.py` (deterministic, table-driven, unit-tested)
Per (client, product fact, advisory of that product):
| condition | status |
|---|---|
| hosting == vendor_cloud | VENDOR_MANAGED (vendor patches; confirm in their status page) |
| version None | CHECK_VERSION (probe it if the host is allow-listed) |
| `versions.check` → None | CHECK_VERSION ("version ambiguous") |
| → True | AFFECTED |
| → False | NOT_AFFECTED |
Exploitability (AFFECTED only):
- `owner_setup_pending` → HIGH ("anyone who reaches the URL can claim the owner account");
- `requires_login == "no"` and `internet_exposed is not False` → HIGH;
- `requires_login == "yes"` and `user_count == 1` → LOW ("needs a login; only one person has one");
- `min_role == "admin"` → LOW;
- `internet_exposed is False` → one level down;
- severity critical → one level up; otherwise MEDIUM; missing data → UNKNOWN.
Each verdict carries `reasons` that cite the fact/condition used.

## `probe.py` — live probe, owned hosts only
- `probe_n8n(base_url, allowlist) -> ProbeResult(version, owner_setup_pending, evidence_url, snippet, error)`.
- Refuse (raise `ProbeNotAllowed`) when the host is not in the allow-list (`demo/probe-targets.json`:
  `{"n8n-a.harborpine.test": "http://<host>:5671", ...}`). This is a hard rule: Rollcall never probes a host
  the agency has not listed as its own.
- n8n does NOT reveal its version to anonymous visitors (verified on 2.8.3: not in `/rest/settings`, not in the
  public JS assets). Rollcall therefore uses what an owner has, in this order:
  1. `GET {base}/rest/settings` (no auth) → `data.userManagement.showSetupOnFirstLoad` = `owner_setup_pending`
     (true = the owner account was never created; anyone who reaches the URL can claim it).
  2. `GET {base}/metrics` (Prometheus, present when the owner set `N8N_METRICS=true`) → line
     `n8n_version_info{version="v2.8.3",major="2",minor="8",patch="3"} 1` → version `2.8.3`, method `"metrics"`.
  3. If the allow-list entry has credentials (env var names, never values in files):
     `POST {base}/rest/login` `{"emailOrLdapLoginId": email, "password": pw}` → cookie →
     `GET {base}/rest/settings` → `data.versionCli`, method `"owner_login"`.
  4. Nothing worked → version None, method `"none"`, error explains what to enable.
- `ProbeResult(host, version, method, owner_setup_pending, evidence_url, snippet, error)`.
- Allow-list file `demo/probe-targets.json`:
  `{"n8n-a.harborpine.test": {"url": "http://127.0.0.1:5671"}, "n8n-b.harborpine.test": {"url": "...",
  "email_env": "ROLLCALL_N8N_B_EMAIL", "password_env": "ROLLCALL_N8N_B_PASSWORD"}, ...}`.
- Timeouts 5 s per request, no redirects to other hosts, response size cap 2 MB.

## `emails.py`
One LLM call per client with ≥1 AFFECTED or CHECK_VERSION verdict. Plain English, ≤ 180 words, what happened,
what it means for *them*, what we will do and when, no blame, no jargon. Output `{subject, body}`. Check: every
version-like token (`\d+\.\d+(\.\d+)?`) and every `GHSA-…` id in the body must exist in that client's facts /
verdicts / advisories; otherwise one regeneration with the problems listed, then `checked=False` + problems.

## `pipeline.py`
`async run(cfg, emit)`: load agency → fetch advisories (since = `cfg.since`, default 2026-11-01) → extract all
clients (asyncio.Semaphore(cfg.concurrency=8)) → conditions for relevant advisories → verdicts → probe
CHECK_VERSION rows whose host is allow-listed, re-verdict → emails → summary. `emit(event: dict)` is called for
every step: `{"type": "fact"|"advisories"|"condition"|"verdict"|"probe"|"email"|"call"|"error"|"done", ...}`.
End user id for Nexus = `"client-" + sha256(client_id)[:10]`; session id = run id.

## `app.py` + UI
FastAPI: `GET /` (static `index.html`), `POST /api/runs` → run id, `GET /api/runs/{id}/events` (SSE),
`GET /api/runs/{id}` (full state JSON), `GET /api/savings`, `GET /api/health`. UI: one page, readable in a
1080p screen recording: header (run button, timer, calls, cost, models used), left = stack registry table
(client · product · version · hosting · evidence on hover · served model chip · rejected rows struck through),
right = advisory feed (GHSA id, severity, published, summary), bottom = verdict board with three columns
(Affected / Check version / Clear) and a drawer with the email draft.

## Tests
`uv run pytest -q` must pass offline (snapshot mode, FakeNexus). No test calls the network.

## Rules
- No secrets in the repo. `.env` is git-ignored. Keys only from the environment.
- No real people or companies in data or tests. The agency and all clients are fictional.
- The probe only touches allow-listed hosts.
