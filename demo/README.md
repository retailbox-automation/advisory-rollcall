# Demo: live probe of the agency's own n8n instances

Three real n8n containers stand in for the agency's own demo boxes
(`n8n-a`, `n8n-b`, `n8n-c` on the fictional `harborpine.test` domain).
Each is a different version and exposes a different set of owner signals:

| Host label | Container | n8n tag | Port | `N8N_METRICS` | Owner setup |
|---|---|---|---|---|---|
| `n8n-a.harborpine.test` | `n8n-a` | 2.8.3 | `127.0.0.1:5671` | `true` | pending on purpose |
| `n8n-b.harborpine.test` | `n8n-b` | 2.41.5 | `127.0.0.1:5672` | `false` | created by setup script |
| `n8n-c.harborpine.test` | `n8n-c` | 3.6.1 | `127.0.0.1:5673` | `true` | created by setup script |

> **Rule:** Rollcall only probes hosts the agency lists as its own. Every target
> must appear in `demo/probe-targets.json`; `probe_n8n` raises `ProbeNotAllowed`
> for any other host and for raw URLs passed instead of a host label.

## 1. Start the containers

```bash
docker compose -f demo/docker-compose.yml up -d
docker compose -f demo/docker-compose.yml ps
```

Ports bind to `127.0.0.1` only. Each container has its own named volume
(`n8n_a_data`, `n8n_b_data`, `n8n_c_data`). To start over from a clean state:

```bash
docker compose -f demo/docker-compose.yml down -v
```

## 2. Create the owners on n8n-b and n8n-c

Pick fictional demo credentials and export them in your shell — never write them
into a file in this repository:

```bash
export ROLLCALL_N8N_B_EMAIL="owner-b@harborpine.test"
export ROLLCALL_N8N_B_PASSWORD="choose-a-demo-password-b"
export ROLLCALL_N8N_C_EMAIL="owner-c@harborpine.test"
export ROLLCALL_N8N_C_PASSWORD="choose-a-demo-password-c"

bash demo/setup_owners.sh
```

The script waits for `/rest/settings` on n8n-b and n8n-c, then calls
`POST /rest/owner/setup`. It fails with a clear message if any of the four
variables is unset. **n8n-a is left untouched**, so its owner setup stays
pending (anyone who reaches it could claim the owner account).

## 3. Run the probe

```bash
uv run python - <<'PY'
import asyncio, json
from rollcall.probe import load_allowlist, probe_n8n

async def main():
    allowlist = load_allowlist("demo/probe-targets.json")
    for label in allowlist:
        result = await probe_n8n(label, allowlist)
        print(json.dumps(result.model_dump(), indent=2))

asyncio.run(main())
PY
```

Expected results:

- `n8n-a.harborpine.test`: `version="2.8.3"`, `method="metrics"`,
  `owner_setup_pending=true`.
- `n8n-b.harborpine.test`: `version="2.41.5"`, `method="owner_login"`
  (metrics are off, so the probe logs in with the env vars named in the
  allow-list entry and reads `data.versionCli`).
- `n8n-c.harborpine.test`: `version="3.6.1"`, `method="metrics"`,
  `owner_setup_pending=false`.

If owner login fails (wrong credentials, env vars unset), the result has
`version=null`, `method="none"` and an `error` that says which env var names to
check — credential values never appear in the result, logs or exceptions.

### Probing from another machine on the LAN

The allow-list file targets `127.0.0.1`. To reach the demo containers from
another host (for example a LAN hostname), set `ROLLCALL_DEMO_HOST` before
calling `load_allowlist`:

```bash
ROLLCALL_DEMO_HOST=buildbox.lan uv run python ...
```

It replaces the host part of every allow-list URL (keeping the ports 5671–5673).
The allow-list keys (`n8n-a.harborpine.test`, ...) stay the same.

## Stop

```bash
docker compose -f demo/docker-compose.yml down       # keep data
docker compose -f demo/docker-compose.yml down -v    # remove volumes too
```
