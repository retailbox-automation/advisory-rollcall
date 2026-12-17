# Evidence log

Each claim in the README or the demo video has an id, the command that checks it, and what we saw when we checked.
Times are UTC.

| Id | Claim | Check | Result (when) |
|---|---|---|---|
| E1 | n8n's advisories of 2026-12-10 were published in the vendor repository but were not yet in the global GitHub Advisory Database | `gh api /repos/n8n-io/n8n/security-advisories?per_page=10` vs `gh api /advisories/GHSA-2hp6-wg77-qcr7` (also GHSA-hgrm-32rp-xj83, GHSA-wmc2-39vm-5q69) | Repository: present, published 2026-12-10. Global database: HTTP 404 for all three (2026-12-17 19:10:54Z). |
| E2 | Ranges are per release line; a naive "any range matches" check is wrong | `uv run pytest -q tests/test_versions.py tests/test_advisories.py -k 2hp6` | 2.41.5 is patched on the 2.41 line although `< 2.42.1` matches (2026-12-17). |
| E3 | n8n does not reveal its version to anonymous visitors | Start `docker.n8n.io/n8nio/n8n:2.8.3`; `curl /rest/settings` (no auth); search the public JS assets for the exact string `2\.8\.3` | No `versionCli` in anonymous settings; 0 exact matches in the index/src/constants assets. `/metrics` (with `N8N_METRICS=true`) and `/rest/settings` after owner login do show it (2026-12-17 18:30–18:31Z). |
| E4 | n8n 2.41.5 binds the session to a `browser-id` header | Owner login, then `/rest/settings` with the cookie only vs with the same `browser-id` header | `versionCli` missing without the header, `2.41.5` with it (2026-12-17). |
| E5 | Every Rollcall model call goes to Nexus Auto and reports the serving model | Any run's `call` events / `docs/ENGINEERING.md` §6 | Live run 262c96e4af43: 124 calls, all `deepseek-v4p1-flash-1214-ultrafast`, 30.5 s, $0.19. Recorded run 6da4d688d40c (`demo/replay/2026-12-17-run-6da4d688d40c.jsonl`): 123 calls — `deepseek-v4p1-flash-1214-ultrafast` ×118, `glm-5p3` ×5. Recorded run 81e5e1f99fb3 (`demo/replay/2026-12-17-run-81e5e1f99fb3.jsonl`): 124 calls — ×123 and `glm-5p3` ×1, 32.4 s, $0.21. Recorded run d24f91d23b5a (`demo/replay/demo-run.jsonl`, used by the replay and static site, after concurrent advisory fetch): 123 calls — ×121 and `glm-5p3-flash` ×2, first model call at 1.5 s, 24.6 s, $0.17 (2026-12-17). |
| E6 | Extraction accuracy and red-team results | `uv run python -m rollcall eval --runs 3` | See `eval/RESULTS.md` (date inside the file). |
