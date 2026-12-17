# Rollcall

When a security advisory drops, Rollcall takes the roll call of an agency's clients: who runs the affected
product, on which version, where it is hosted, and whether the hole is reachable there.

See `docs/SPEC.md` for the product spec (the contract) and `CLAUDE.md` for how to work in this repo.

Quick start:

```bash
uv sync
uv run pytest -q
```
