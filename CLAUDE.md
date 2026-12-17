# Rollcall — instructions for the coding agent

This repository is built during the Fireworks Ultra-fast Buildathon (Dec 14–20, 2026) with Claude Code connected
to **Fireworks Nexus Auto (open-weight models only)**. Read `docs/SPEC.md` before changing code; it is the contract.

## How to work
- Python 3.12, package `rollcall/`, tests in `tests/`. Use `uv`: `uv sync`, `uv run pytest -q`.
- Implement exactly the work package you are given. Do not rename fields of `rollcall/models.py`.
- Write tests together with the code. Tests must pass offline: no network in tests (use `FakeNexus`,
  `data/advisories-snapshot/`, `httpx.MockTransport`).
- Before you finish: run `uv run pytest -q` and make it pass. Then `git add` your files and `git commit` with a
  short message `<area>: <what>`. One work package = one or a few commits.
- Stay inside this repository. Do not edit files outside it. Do not install global tools.

## Hard rules
- Never write API keys, tokens or passwords into files. Keys come from environment variables only.
- No real people, companies or client names anywhere. All data is fictional.
- `probe.py` must refuse hosts that are not in the allow-list.
- Keep dependencies minimal (fastapi, uvicorn, httpx, pydantic; dev: pytest, pytest-asyncio).
- Code comments and docs in English. Prefer clear, small functions over clever ones.
