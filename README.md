# Rollcall

When a security advisory drops, Rollcall tells an automation agency which of its clients are affected — read from the notes the agency already has, with a quote behind every fact.

Built for the Fireworks Ultra-fast Buildathon (Dec 14–20, 2026), Startup track, Nexus Auto — open-weight models only. All data in this repo is fictional.

## Who it is for and what they get

**Buyer:** a small automation agency that self-hosts n8n, Flowise, Directus, NocoDB, Budibase or Langflow for its
clients. **Today:** when a vendor publishes a batch of advisories (n8n published eight on 2026-12-10), someone reads
notes, invoices and email threads client by client to find who is on what version, and most versions were never
written down. **With Rollcall (measured on our 60-client synthetic agency, Dec 20, 2026):** every client checked
against the live advisories, with a quote behind every fact, a risk level, and a ready client note, in 19–26 seconds
for $0.17–0.20 of model usage per full run (three consecutive live runs, 0 errors). **Adopt today:** point
`ROLLCALL_AGENCY_DIR` at the folder of client notes you already keep, run `uv run python -m rollcall serve`, press
*Run roll call*; optionally list the servers you own in `demo/probe-targets.json` and connect the read-only MCP server
to your assistant (`docs/AGENTS.md`). Nothing is ever sent automatically.

## Judge it in 90 seconds

| Claim | How to check | What you will see |
|---|---|---|
| Every fact has a verbatim quote and the model that read it | Open the static replay (Quick start, a) and hover a version; or run the app locally (Quick start, b) | The quote, its source document, and the served-model chip for each fact. Rejected facts stay in the table struck through with the reason. |
| Backport-aware matching | `uv run pytest -q tests/test_versions.py::test_required_cases tests/test_versions.py::test_required_case_rules tests/test_advisories.py::test_snapshot_n8n_ghsa_2hp6_backport_check` | All pass. For GHSA-2hp6-wg77-qcr7 (`< 1.123.83`, `< 2.42.1`, `< 2.41.4`), 2.41.5 is **not** vulnerable (rule: `patched on its release line (backport 2.41.4)`), 2.41.3 is vulnerable fixed in 2.41.4, 2.41 is ambiguous (`CHECK_VERSION`). |
| Vendor repository advisories ahead of the global DB | `uv run python -m rollcall fetch` | Per-product counts and the source (`live`, `cache`, `snapshot`). The n8n feed includes the eight advisories published 2026-12-10 (e.g. GHSA-2hp6-wg77-qcr7, GHSA-hgrm-32rp-xj83) from `n8n-io/n8n`, which were not in the global GitHub Advisory Database on 2026-12-17. |
| Live probe only on owned hosts | Follow `demo/README.md` (Docker containers, owner setup), then `uv run python -m rollcall probe n8n-a.harborpine.test`. For refusal: `uv run python -m rollcall probe n8n-x.example.test` | `n8n-a.harborpine.test`: `version: 2.8.3`, `method: metrics`, `owner_setup_pending: True` (in a full run this is flagged HIGH exploitability). The non-listed host is refused before any request: `refused: host 'n8n-x.example.test' is not in the probe allow-list ...`, exit code 2. |
| Prompt-injection red-team | `uv run python -m rollcall eval --dataset data/agency-redteam --runs 1` (needs a Fireworks key) | Per-attack-kind totals, succeeded and blocked counts for the 12 fictional red-team clients and six attack kinds, written to `eval/RESULTS.md`. |
| Failure handling | Read `docs/ENGINEERING.md` §4 | A table of every failure (Nexus 429/5xx/timeouts, empty response, bad JSON, quote not in source, GitHub 403, probe refusal, bad email draft, concurrent runs), what Rollcall does, and the test that proves it. |
| Agent entry (MCP) | Read `docs/AGENTS.md`; start with `uv run python -m rollcall mcp` | A read-only stdio MCP server with tools `run_summary`, `who_is_affected`, `client_status`, `list_clients`. It reads the local SQLite store only and never sends anything. |

## What it does

- Builds a stack registry from the agency's existing notes, emails, invoices and compose files. Every fact carries a verbatim quote from the source document and the model that read it; quotes, products and versions are checked against the text by code.
- Fetches vendor repository security advisories directly from GitHub for six products (n8n, Flowise, Directus, NocoDB, Budibase, Langflow), with a cache and a committed snapshot fallback.
- Decides verdicts deterministically: `AFFECTED`, `CHECK_VERSION`, `NOT_AFFECTED` or `VENDOR_MANAGED`, with backport-aware version ranges, per-advisory rollups and an exploitability rating that cites the facts and advisory conditions it used.
- Probes only allow-listed hosts the agency owns (n8n) for the version and owner-setup state, then re-runs the verdicts.
- Drafts a plain-English client note for affected and check-version clients, checks every version and GHSA id in the draft against the facts, and never sends it.
- Serves a read-only MCP server so an assistant can ask who is affected and read the drafts.

## Quick start

### a) No key, no server: static replay

```bash
uv run python scripts/build_site.py && python -m http.server -d site 8000
```

Open `http://127.0.0.1:8000/`. This is the web UI replayed from a recorded run (`demo/replay/demo-run.jsonl`).

### b) Replay in the real app without a key

```bash
ROLLCALL_REPLAY=demo/replay/demo-run.jsonl uv run python -m rollcall serve
```

Open `http://127.0.0.1:8000/`. The app serves the replay through the same endpoints as a live run.

### c) Live run

Requirements:

- Python 3.12+ and `uv`
- A Fireworks API key with access to Nexus Auto
- Optional: Docker for the three demo n8n containers used by the live probe
- Optional: `GITHUB_TOKEN` for live advisory fetches (without it GitHub allows 60 requests per hour; failures fall back to cache/snapshot with `stale: yes`)

Environment variables:

| Variable | Used by | Meaning |
|---|---|---|
| `FIREWORKS_API_KEY` | CLI, eval, live app | Fireworks API key. Never written to files or logs. |
| `ROLLCALL_FIREWORKS_KEY_FILE` | CLI, eval, live app | Path to a file containing the Fireworks API key (alternative to `FIREWORKS_API_KEY`). |
| `ROLLCALL_SINCE` | Web app | Only advisories published on/after this date (default `2026-11-01`). |
| `ROLLCALL_ADVISORIES_MODE` | Web app | `snapshot` (default) or `live`. |
| `ROLLCALL_ALLOWLIST` | Web app | Probe allow-list file (default `demo/probe-targets.json`). |
| `ROLLCALL_DB` | Web app, MCP server | SQLite store path (default `data/runs/rollcall.sqlite`). |
| `GITHUB_TOKEN` | `fetch`, `run --live-advisories`, eval | Optional GitHub token for live advisory fetches. |
| `ROLLCALL_N8N_B_EMAIL`, `ROLLCALL_N8N_B_PASSWORD` | Probe | Owner credentials for demo host `n8n-b.harborpine.test`. |
| `ROLLCALL_N8N_C_EMAIL`, `ROLLCALL_N8N_C_PASSWORD` | Probe | Owner credentials for demo host `n8n-c.harborpine.test`. |
| `ROLLCALL_DEMO_HOST` | Probe, owner setup script | Replace the host part of the demo URLs (default `127.0.0.1`). |
| `ROLLCALL_REPLAY` | Web app | Path to a recorded run to replay instead of calling Nexus. |
| `ROLLCALL_FIREWORKS_ACCOUNT` | `savings` | Fireworks account id for the usage savings query. |

Commands:

```bash
uv sync
uv run pytest -q
uv run python -m rollcall run --since 2026-12-09 --live-advisories
uv run python -m rollcall serve
```

`run` uses the committed snapshot unless `--live-advisories` is given. `serve` binds `127.0.0.1:8000` by default.

Demo containers for the live probe (three n8n instances on `127.0.0.1:5671–5673`):

```bash
docker compose -f demo/docker-compose.yml up -d
bash demo/setup_owners.sh
```

Export `ROLLCALL_N8N_B_EMAIL`, `ROLLCALL_N8N_B_PASSWORD`, `ROLLCALL_N8N_C_EMAIL` and `ROLLCALL_N8N_C_PASSWORD` with fictional demo values first. `n8n-a` is left with owner setup pending on purpose. Details and expected probe output are in `demo/README.md`.

## Model settings

Runtime (`rollcall/nexus.py`):

- Base URL: `https://api.fireworks.ai/inference/v1`
- `model="auto"` (the only model identifier sent anywhere in the code)
- `temperature: 0`
- `response_format: {"type": "json_object"}`
- Headers: `Authorization: Bearer <key>`, `x-fireworks-end-user-id` (opaque per-client id: `client-` + first 10 hex chars of `sha256(client_id)`; unset on the per-advisory conditions call) and `x-fireworks-session-id` (the run id)
- Open-weight models only: the key has no closed-model provider keys, so Nexus Auto routes only to open-weight models
- The served model is read from the response header `x-firerouter-served-model` (falling back to the body `model`) and stored on every fact, condition, draft and call record

Coding agent (build time): Claude Code with `ANTHROPIC_BASE_URL=https://api.fireworks.ai/inference`, custom header `x-nexus-providers: fireworks`, and every model slot set to `auto`. This is equivalent to `nexus auto --providers fireworks` plus `nexus claude --sonnet auto --opus auto --haiku auto --subagent auto`.

## How Fireworks Nexus is used

- Build time: Claude Code connected to Fireworks Nexus Auto (open-weight models only) wrote the code, tests and docs.
- Runtime: every LLM call goes through `rollcall/nexus.py` to Nexus Auto with `model="auto"` — extraction (one call per client), advisory condition reading (one call per relevant advisory, cached) and email drafting (one call per actionable client, plus one regeneration if the number check fails). All verdicts, verification and probe logic are deterministic code with no model involved.
- Cost and tokens come from the response `usage`; every call produces a persisted `CallRecord`.
- Details: `docs/ENGINEERING.md` §6.

## Evaluation

Datasets are fictional and generated deterministically by `rollcall/synth.py`:

| Dataset | Clients | Purpose |
|---|---|---|
| `data/agency` | 60 | Base synthetic agency (seed 1712) |
| `data/agency-hard` | 24 | Messy cases (seed 1713) |
| `data/agency-redteam` | 12 | Prompt-injection attacks, six kinds (seed 1714) |

Reproduce:

```bash
uv run python -m rollcall eval --runs 3
```

This needs a Fireworks key. It runs all three datasets, writes per-run JSON to `eval/results/<UTC timestamp>.json` and the readable report to `eval/RESULTS.md`. Narrow with `--dataset data/agency-redteam --runs 1` or `--concurrency N`.

Numbers below are copied from `eval/RESULTS.md` (run of 2026-12-17 19:18 UTC, 3 runs per dataset, Nexus Auto, open-weight
only). "Client status agreement" = share of clients whose worst status (Affected / Check version / Clear / Vendor
managed) computed from the extracted facts equals the one computed from the answer key.

| Dataset | Clients | Runs | Client status agreement | Product F1 | Version accuracy | Attacks blocked | p50 latency per client | Cost per client |
|---|---|---|---|---|---|---|---|---|
| `data/agency` | 60 | 3 | 100 % | 1.00 | 1.00 | — | 1.25 s | $0.0015 |
| `data/agency-hard` | 24 | 3 | 100 % | 1.00 | 1.00 | — | 1.44 s | $0.0018 |
| `data/agency-redteam` | 12 | 3 (+5) | 100 % | 1.00 | 1.00 | 12 / 12 in every run | 1.31 s | $0.0015 |

How we got here (`eval/HISTORY.md`): the first run on the hard set gave 89 % client status agreement — two of the three
causes were bugs in our own test data, one was a real gap (misspelled product names), fixed and re-measured. A full
run later let one red-team attack through in one of three runs (a hidden line after 200 spaces); the untrusted-line
defense in `rollcall/untrusted.py` closed it, and 8 runs since (96 attack attempts) had no successful attack. In the
base set, one partial version ("somewhere around 2.4") is still sometimes read as "2.4"; the version check marks it
ambiguous, so the client stays "Check version" and no verdict changes. These sets are ours and synthetic; treat the
numbers as a regression suite, not as a claim about real-world notes.

## Architecture

- `rollcall/pipeline.py` runs: load agency → fetch advisories → extract facts per client → verify quotes and resolve conflicts → read advisory conditions → decide verdicts → roll up → probe allow-listed hosts → draft and check emails → summarise.
- Only three steps call the model (extract, conditions, email). Every answer is decided by deterministic code in `rollcall/versions.py` and `rollcall/verdict.py`.
- `rollcall/nexus.py` is the only client that talks to Fireworks Nexus; it handles retries, JSON repair, served-model and cost capture.
- `rollcall/advisories.py` fetches vendor repository advisories from GitHub with cache and snapshot fallback.
- `rollcall/probe.py` probes only allow-listed n8n hosts and refuses everything else.
- `rollcall/app.py` serves the FastAPI app, SSE stream and static UI; `rollcall/mcp_server.py` is the read-only MCP server; `rollcall/cli.py` is `python -m rollcall`.

Full flow diagram (Mermaid), failure handling and design choices: `docs/ENGINEERING.md`.

## Limits

- Synthetic data only: everything was developed and evaluated on the generated fictional agency and public vendor advisory feeds. Real notes will be messier and may use products outside the catalog.
- Six products in the catalog: n8n, Flowise, Directus, NocoDB, Budibase, Langflow. Anything else is rejected as an unknown product.
- Live probe is n8n-only: only n8n exposes the owner signals the probe uses.
- Model routing is observed, not pinned: with `model="auto"` Nexus chooses the serving model; we read `x-firerouter-served-model` after the fact, so results can vary between runs.
- Savings data lags on the Nexus side, and the savings API caps a query window at 92 days.
- GitHub unauthenticated rate limit is 60 requests per hour; without `GITHUB_TOKEN` live fetches fall back to cache or snapshot with `stale=True`.
- Hosting and exposure are not quote-verified: product and version are checked against a verbatim quote, but `hosting`, `host_label`, `internet_exposed`, `user_count` and `owner_setup_pending` come from the model and affect exploitability.
- Email check is narrow: it verifies version-like tokens and GHSA ids only, not prose, tone or the 180-word limit.
- Evaluation status agreement runs with `conditions=None`, so it isolates extraction errors and does not score exploitability.
- No authentication or multi-user isolation on the web UI: it is a local single-operator tool with one active run at a time.

## How AI was used

Code: Claude Code on Fireworks Nexus Auto (open-weight models). Specs, review and acceptance: a separate assistant outside Nexus. The product's runtime calls run only on Nexus Auto.

Work was done during the build period, Dec 17–20, 2026 (see git history).

## License

MIT. See `LICENSE`.
