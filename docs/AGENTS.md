# Connecting Rollcall to your AI assistant (MCP)

Rollcall ships a read-only MCP server (`rollcall/mcp_server.py`) over stdio. It reads the local SQLite
store (`ROLLCALL_DB`, default `data/runs/rollcall.sqlite`) written by `python -m rollcall run --db ...` or
the web UI. It never calls Nexus, GitHub or the probe, and email drafts are never sent.

## Claude Code

```bash
claude mcp add rollcall -- uv run --directory <repo> python -m rollcall mcp
```

Set `ROLLCALL_DB` if your store lives somewhere other than `data/runs/rollcall.sqlite`, for example:

```bash
claude mcp add rollcall -e ROLLCALL_DB=/path/to/rollcall.sqlite -- uv run --directory <repo> python -m rollcall mcp
```

Claude Desktop and Cursor accept the same command in their MCP server configuration (`command: "uv"`,
`args: ["run", "--directory", "<repo>", "python", "-m", "rollcall", "mcp"]`).

## Tools

- `run_summary(run_id?)` — latest (or given) run: when, clients by status, advisories count, calls, cost,
  models used, stale flag.
- `who_is_affected(ghsa_id)` — clients with a verdict for an advisory: client, product, version, status,
  exploitability, fixed_in, top 2 reasons.
- `client_status(client)` — by client id or name substring: worst status, products, evidence quotes, the
  draft note (subject + body) if any, and `"sent": false`.
- `list_clients(status?, limit?)` — clients with worst status and worst exploitability.

## Example conversation

> **You:** Which of our clients does GHSA-hgrm-32rp-xj83 hit?
>
> **Assistant** *(calls `who_is_affected("GHSA-hgrm-32rp-xj83")`)*: Three clients have a verdict for this
> n8n advisory: Alder Bakery is AFFECTED (n8n 2.41.3, fixed in 2.41.4, HIGH exploitability because the
> webhook is public); Birch Studio is CHECK_VERSION (version not recorded, hosted on
> n8n-a.harborpine.test); Cedar Works is NOT_AFFECTED (n8n 2.41.5, patched on its release line).
>
> **You:** Draft the note for Alder Bakery.
>
> **Assistant** *(calls `client_status("Alder Bakery")`)*: Here is the draft Rollcall prepared (not sent):
> subject "A security update for your n8n setup" …
