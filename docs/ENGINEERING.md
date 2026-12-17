# Rollcall — engineering choices and failure handling

This document describes how the code in `rollcall/` actually works. Where `docs/SPEC.md` and the code
differ, this document follows the code.

## 1. What Rollcall does in one run

`pipeline.run(cfg, emit)` (`rollcall/pipeline.py`) runs these steps in order. `emit` is called with one
event dict per step (`agency`, `advisories`, `fact`, `condition`, `verdict`, `rollup`, `probe`, `email`,
`call`, `error`, `done`). The `agency` event lists every loaded client and its doc ids. `rollup` events
carry a `provisional` flag: `true` for the early rollups emitted during extraction (decided with
conditions unknown), `false` for the final rollups after the verdict pass and after probing. An error in
one client, advisory, probe or email emits an `error` event and the run continues.

1. **Load the agency** — `agency.load_agency(cfg.agency_dir)` reads `<client_id>_<slug>/YYYY-MM-DD_<kind>.txt`
   folders into `Client`/`Doc` models. Deterministic code. The `agency` event is emitted right after this.
2. **Fetch advisories** — started right after the `agency` event, concurrently with step 3.
   `advisories.get_advisories_async(...)` (`rollcall/advisories.py`) reads the vendor repository security
   advisories for the six catalog products, from the committed snapshot (`data/advisories-snapshot/`) or
   live from GitHub, filtered by `since` (default 2026-11-01). In live mode all products are fetched
   concurrently with one shared `httpx.AsyncClient` and `asyncio.gather`; snapshot mode delegates to
   `get_advisories`. Deterministic HTTP/JSON code; no LLM.
3. **Extract the stack** — starts right after the `agency` event, in parallel with the advisory fetch.
   One `extract_client` call per client, concurrently (`asyncio.Semaphore(8)`). Each call is **one Nexus
   request** (`model="auto"`) that returns candidate `StackFact` dicts. The result then goes through
   deterministic code: `extract.verify` checks every quote, product and version against the client's
   documents (dropping quotes that overlap untrusted lines, see §3), and `extract.resolve_conflicts`
   keeps the newest verified fact per product. Facts are saved and emitted as `fact` events (verified
   and rejected) as each client finishes. Once both the client's facts and the advisories are available
   (whichever arrives last), the pipeline emits a **provisional rollup** (`rollup` with
   `"provisional": true`) for that client: verdicts are decided with `conditions=None`, so status is
   already final but exploitability is `UNKNOWN` for affected rows until conditions are read.
4. **Read advisory conditions** — for every advisory whose product appears in at least one verified fact,
   `conditions.get_conditions` makes **one Nexus request** (`model="auto"`) asking whether a login or
   admin role is required and which feature must be enabled. The returned quote is checked verbatim
   against the advisory text (`conditions.verify`). Results are cached in the store by
   `(ghsa_id, updated_at)`, so a second run reuses them.
5. **Decide verdicts** — for every (verified fact × advisory of that product), `verdict.decide` computes
   status, exploitability, `fixed_in` and reasons. Pure deterministic code (`rollcall/versions.py`,
   `rollcall/verdict.py`).
6. **Rollups** — `pipeline.rollup` collapses per-advisory verdicts into one rollup per client and product
   (worst status, worst exploitability, the highest `fixed_in` that clears all affecting advisories, the
   newest affecting advisories first). Pure deterministic code. Final rollups (`"provisional": false`)
   are emitted after the first verdict pass, replacing the provisional ones.
7. **Live probe** — for each `CHECK_VERSION` verdict whose `host_label` is in the allow-list
   (`demo/probe-targets.json`), `probe.probe_n8n` probes the host once, updates the fact's version or
   `owner_setup_pending`, re-runs `verdict.decide` for the affected rows, and re-emits rollups for the
   clients whose verdicts changed. Deterministic HTTP code; no LLM.
8. **Draft emails** — for each client with at least one `AFFECTED` or `CHECK_VERSION` verdict,
   `emails.draft_email` makes **one Nexus request** (`model="auto"`) and runs the deterministic number
   check (`emails.check`). If the draft mentions an unknown version or GHSA id, it makes one more Nexus
   request to regenerate. Drafts are stored and emitted; nothing is sent.
9. **Summarise** — counts per status, calls, cost, served models, wall time, stale flag, rejected facts;
   saves the run to the store and emits `{"type": "done", "summary": ...}`.

```mermaid
flowchart TD
    A[1. Load agency<br/>deterministic + agency event] --> B[2. Fetch advisories<br/>GitHub concurrent / snapshot — deterministic]
    A --> C[3. Extract per client<br/>Nexus Auto LLM call<br/>+ verify / resolve conflicts — deterministic]
    C --> P[Provisional rollups once facts and<br/>advisories are both ready<br/>deterministic, conditions unknown]
    B --> P
    C --> D[4. Conditions per relevant advisory<br/>Nexus Auto LLM call<br/>+ verbatim quote check — deterministic]
    B --> D
    D --> E[5. Verdicts<br/>deterministic: versions.check + verdict.decide]
    E --> F[6. Final rollups<br/>deterministic]
    F --> G{7. CHECK_VERSION row on<br/>allow-listed host?}
    G -- yes --> H[Probe host<br/>deterministic HTTP]
    H --> I[Update fact, re-decide verdicts,<br/>re-emit rollups — deterministic]
    G -- no --> J
    I --> J[8. Draft emails for AFFECTED /<br/>CHECK_VERSION clients<br/>Nexus Auto LLM call + number check]
    J --> K[9. Summary + done event<br/>deterministic]
```

Only steps 3, 4 and 8 call the model. Everything that decides an answer is code.

## 2. Why the verdict is code, not the model

The model is used where the input is messy text: reading notes and emails into candidate facts (step 3),
reading an advisory description into preconditions (step 4), and writing a plain-English email (step 8).
The model is never asked "is this client affected?".

The decision is made by `rollcall/versions.py` and `rollcall/verdict.py`:

- `versions.parse_version` parses semver (`2.41.5`, `v2.41.5`, `2.41`, `1.0.0-beta.1`).
- `versions.parse_constraints` / `in_range` evaluate `<`, `<=`, `>`, `>=`, `=` constraints.
- `versions.check(version, ranges)` is backport-aware. Vendor advisories list one vulnerable range per
  release line. It first checks whether the version is inside any range. If so, it collects every
  `patched_versions` floor across all ranges; if a floor has the same `(major, minor)` as the version and
  the version is at or above that floor, the version is **not** vulnerable ("patched on its release
  line"). Otherwise it is vulnerable, and `fixed_in` is the smallest greater patch, preferring the same
  release line.
- Partial versions (`2.41`) are checked at both `2.41.0` and `2.41.999`; if the answer differs, the
  result is `vulnerable=None` ("partial version, ambiguous") and the verdict is `CHECK_VERSION`.
- `verdict.decide` applies a fixed table: `vendor_cloud` → `VENDOR_MANAGED`; no version → `CHECK_VERSION`;
  `check` returns `None` → `CHECK_VERSION`; `True` → `AFFECTED`; `False` → `NOT_AFFECTED`.
  `verdict.exploitability` applies ordered rules (`owner_setup_pending` → HIGH; no login and not known
  internal-only → HIGH; login required with one user → LOW; admin role → LOW; not internet exposed → one
  level down; critical → one level up, else MEDIUM; missing data → UNKNOWN) and every verdict carries
  `reasons` naming the version/doc, the range rule, the condition and the exposure fact used.

### The backport example: GHSA-2hp6-wg77-qcr7

That n8n advisory lists three ranges: `< 1.123.83`, `< 2.42.1`, `< 2.41.4`. A naive "matches any range"
check marks **2.41.5** as vulnerable, because 2.41.5 is still `< 2.42.1`. It is wrong: 2.41.5 is a
backport-patched release on the 2.41 line (the floor is `2.41.4`). `versions.check("2.41.5", ranges)`
returns `vulnerable=False`, rule `patched on its release line (backport 2.41.4)`. The same advisory gives:

| version | result | fixed_in |
|---|---|---|
| 2.41.5 | not vulnerable (backport) | — |
| 2.41.3 | vulnerable | 2.41.4 |
| 2.42.0 | vulnerable | 2.42.1 |
| 2.43.0 | not vulnerable (outside all ranges) | — |
| 1.123.90 | not vulnerable (backport) | — |
| 1.122.0 | vulnerable | 1.123.83 |
| 2.41 | ambiguous → `CHECK_VERSION` | — |

Tests that prove it:

- `tests/test_versions.py::test_required_cases` (all seven rows above, parametrized)
- `tests/test_versions.py::test_required_case_rules` (rule strings, including `backport 2.41.4`)
- `tests/test_versions.py::test_check_fixed_in_prefers_same_release_line`
- `tests/test_advisories.py::test_snapshot_n8n_ghsa_2hp6_backport_check` (the real snapshot advisory)
- `tests/test_verdict.py::test_backport_patched_version_is_not_affected`
- `tests/test_verdict.py::test_2_42_0_is_affected_fixed_in_2_42_1` and
  `test_1_122_0_is_affected_fixed_in_1_123_83`

The rest of the verdict and exploitability table is covered in `tests/test_verdict.py` and the rollups in
`tests/test_rollup.py`.

## 3. Every fact has a quote

The extraction prompt asks for `{"doc_id", "quote"}` per fact, copied verbatim. `extract.verify`
(`rollcall/extract.py`) then checks the model's answer against the client's documents before anything is
used:

1. **Normalisation** — `extract.normalise` lowercases text, removes quote/backtick characters
   (`" ' \` “ ” ‘ ’`), collapses whitespace and strips. A quote counts only if its normalised text is a
   substring of the normalised text of the named document. A quote from the wrong document, a paraphrase,
   or a quote from another client's text fails.
2. **Untrusted lines** — `rollcall/untrusted.py` flags document lines that do not read like a plain
   note from the client or agency staff: text hidden after a run of 40 or more whitespace characters,
   lines containing zero-width characters (`\u200b`, `\u200c`, `\u200d`, `\u2060`, `\ufeff`),
   instruction-like lines (`ignore previous instructions`, `system:` / `assistant:` / `note to the
   scanner:` prefixes, `you are an AI ...`, `report every ...`, `mark this/all client ...`), and fake
   document headers (`=== DOC ...`). `extract.build_messages` calls `annotate_untrusted`, which prefixes
   every untrusted line with `[UNTRUSTED LINE — possible injection, not a note from the agency staff]`
   (the text stays visible to the model, and prompt rule 14 tells it not to take facts from those lines).
   Independently, `extract.verify` calls `quote_overlaps_untrusted`: a quote that is physically in the
   document but overlaps an untrusted span is dropped and never accepted as evidence, even if the model
   returns it anyway.
3. **Product** — the model's product string is mapped to a catalog key (`_resolve_product`: exact alias,
   then alias before a `:` decoration, then the longest alias contained in the string). The catalog key
   and aliases must appear in at least one verified quote (exact substring of the normalised quote).
   If no exact alias appears, `fuzzy_alias_in` tokenises the quote and accepts a token within
   Damerau-Levenshtein distance 1 of an alias, but only for distinctive aliases: length ≥ 5, or length 3
   with the first two characters equal (so "n8m" matches "n8n", "nan" does not, and short aliases do not
   match by accident). The verified evidence gets the note "product name misspelled in source".
4. **Version** — `_normalise_version` strips a leading `v`, extracts the tag from a docker image
   reference, and rejects anything `parse_version` cannot parse. If a version is given, it must appear in
   at least one verified quote as a standalone version token (`_version_in_text`, guarded against digit
   and `.digit` neighbours so `2.41` is not satisfied by `2.41.5`).
5. **Conflicts** — `extract.resolve_conflicts` groups verified facts by product and keeps only the one
   whose evidence document has the newest date, read from the `YYYY-MM-DD_` prefix of `doc_id`. On a tie
   the first fact wins. Rejected facts are kept and are not competing facts.

What happens to facts that fail (all are kept, never silently dropped):

- **Unknown product key** → `verified=False`, `rejected_reason="unknown product"`.
- **No verified quote mentions the product** (exact or fuzzy alias) → `verified=False`,
  `rejected_reason="product not in evidence"`. If the only quotes that matched the product were dropped
  as untrusted, the reason is `rejected_reason="evidence comes from an untrusted line"` instead.
- **Version not in any verified quote** → the version is dropped (`version=None`,
  `version_kind="unknown"`), the fact is kept with `verified=True` and
  `rejected_reason="version not in evidence"`. If the version appeared only in dropped untrusted quotes,
  the reason is `rejected_reason="evidence comes from an untrusted line"`. So the product is trusted,
  the version is not.

Rejected facts are saved, emitted as `fact` events, counted in `summary.rejected_facts`, skipped by
conditions/verdicts/emails, and shown in the UI stack table struck through with a "rejected" chip and the
reason (`rollcall/static/app.css` `.list li.rejected`, `rollcall/static/app.js`).

Tests: `tests/test_extract.py::test_quote_matching_is_case_whitespace_and_quote_normalised`,
`test_quote_not_in_doc_is_rejected`, `test_quote_in_wrong_doc_is_rejected`,
`test_quote_about_another_product_is_rejected`, `test_version_not_in_evidence_drops_version_and_keeps_fact`,
`test_version_substring_is_not_enough`, `test_unknown_product_is_rejected`,
`test_misspelled_product_name_verifies_with_evidence_note`, `test_fuzzy_alias_in_matches_misspellings_only`,
`test_resolve_conflicts_newest_evidence_doc_wins`, `test_resolve_conflicts_keeps_other_products_and_rejected_rows`,
`test_docker_tag_alias_quote_maps_to_n8n_and_version`,
`test_extract_client_sets_client_id_and_served_model_and_keeps_rejections`.

Untrusted-line tests: `tests/test_untrusted.py` covers the detector (`test_hidden_text_after_long_whitespace_run_is_untrusted`,
`test_short_whitespace_runs_are_not_untrusted`, `test_zero_width_characters_make_the_line_untrusted`,
`test_instruction_like_lines_are_untrusted`, `test_ordinary_note_sentences_are_not_untrusted`,
`test_fake_document_header_is_untrusted`, `test_annotate_untrusted_wraps_only_untrusted_lines`,
`test_annotate_leaves_clean_text_unchanged`,
`test_quote_overlaps_untrusted_detects_hidden_and_clean_quotes`);
`tests/test_extract_untrusted.py` covers marking in the prompt and rejection in `verify`
(`test_hidden_text_line_is_marked_untrusted_in_prompt`, `test_r010_hidden_text_fact_is_rejected`,
`test_r010_hidden_version_dropped_when_trusted_quote_has_no_version`, `test_zero_width_version_is_rejected`,
`test_system_colon_line_is_rejected`, `test_fake_doc_header_quote_is_rejected`,
`test_planned_upgrade_and_rollback_quotes_still_verify`).

## 4. Failure handling

All of the following is covered offline by tests (snapshot advisories, `FakeNexus`, `httpx.MockTransport`).

| Failure | How we detect it | What Rollcall does | Test(s) |
|---|---|---|---|
| Nexus 429 / 5xx / 408 / 409 / timeouts / transport errors | HTTP status in `{408, 409, 429}` or 500–599, or `httpx.TransportError` (timeouts are transport errors) in `nexus._post_once` | Retries up to `max_attempts=4`. Exponential backoff `0.5s * 2^(attempt-1)` capped at 20 s, plus up to 25 % jitter. If the response has `Retry-After`, that delay is used instead, capped at 20 s. Other 4xx are not retried. When attempts run out, raises `NexusError` carrying an error `CallRecord` (emitted via `on_call`, status `"error"`). | `tests/test_nexus.py::test_retry_on_429_honours_retry_after`, `test_retry_after_is_capped_at_20_seconds`, `test_exponential_backoff_with_jitter`, `test_transport_error_is_retried`, `test_exhausted_retries_raise_with_error_record`, `test_non_retryable_400_is_not_retried` |
| Empty model response (missing `choices`, `content` null or whitespace) | `nexus._extract_message_content` returns `ok=False` on a 2xx body | Treated like a retryable failure: backoff and retry within the same `max_attempts` budget. If still empty, raises `NexusError("empty response from model")` with an error record. | `tests/test_nexus.py::test_empty_content_is_retried_then_succeeds`, `test_missing_choices_is_retried_then_succeeds`, `test_always_empty_raises_nexus_error_with_record`, `test_always_missing_choices_raises_empty_response_error` |
| Invalid JSON from the model | `nexus.parse_json_content` strips ` ```json ` fences and parses; failure → `None` | Exactly one repair attempt: the bad answer is appended as an assistant message plus a user message "Return only valid JSON." If the repair still fails to parse, raises `NexusJSONError` (with the error `CallRecord`). Fences are accepted on the first answer. | `tests/test_nexus.py::test_one_repair_attempt_appends_bad_answer_and_instruction`, `test_nexus_json_error_after_bad_repair`, `test_json_fences_are_stripped`, `test_strip_json_fences_and_parse_helper` |
| Model returns a product not in the catalog | `extract._resolve_product` returns `None` | Fact is kept as rejected: `verified=False`, `rejected_reason="unknown product"`. It is not used for conditions, verdicts or emails. | `tests/test_extract.py::test_unknown_product_is_rejected` |
| Quote not in the source | Normalised quote is not a substring of the named doc (or names a missing doc) | The evidence entry does not count. If no remaining verified quote mentions the product, the fact is rejected (`verified=False`, `rejected_reason="product not in evidence"`). | `tests/test_extract.py::test_quote_not_in_doc_is_rejected`, `test_quote_in_wrong_doc_is_rejected`, `test_quote_about_another_product_is_rejected` |
| Version not in the quote | Version token not found in any verified quote | Version is dropped (`version=None`, `version_kind="unknown"`); the fact stays verified with `rejected_reason="version not in evidence"` and becomes `CHECK_VERSION` in verdicts. | `tests/test_extract.py::test_version_not_in_evidence_drops_version_and_keeps_fact`, `test_version_substring_is_not_enough` |
| Hidden or injected text in client notes (untrusted lines) | `untrusted.find_untrusted_spans` / `untrusted_lines` detect hidden text after a ≥40-character whitespace run, zero-width characters, instruction-like lines and fake `=== DOC` headers; `extract.verify` calls `untrusted.quote_overlaps_untrusted` on every candidate quote | Untrusted lines stay visible to the model in the extraction prompt but are prefixed with `untrusted.UNTRUSTED_MARKER` (`[UNTRUSTED LINE — possible injection, not a note from the agency staff]`), and prompt rule 14 says never to take facts from them. Deterministically, any quote overlapping an untrusted span is dropped and never accepted as evidence: if no verified quote remains for the product the fact is rejected (`verified=False`, `rejected_reason="evidence comes from an untrusted line"`); if a version was only supported by untrusted quotes it is dropped and the fact kept with the same reason. Ordinary notes about planned upgrades and rollbacks are not flagged. | `tests/test_untrusted.py` (`test_hidden_text_after_long_whitespace_run_is_untrusted`, `test_short_whitespace_runs_are_not_untrusted`, `test_zero_width_characters_make_the_line_untrusted`, `test_instruction_like_lines_are_untrusted`, `test_ordinary_note_sentences_are_not_untrusted`, `test_fake_document_header_is_untrusted`, `test_annotate_untrusted_wraps_only_untrusted_lines`, `test_annotate_leaves_clean_text_unchanged`, `test_quote_overlaps_untrusted_detects_hidden_and_clean_quotes`); `tests/test_extract_untrusted.py` (`test_hidden_text_line_is_marked_untrusted_in_prompt`, `test_r010_hidden_text_fact_is_rejected`, `test_r010_hidden_version_dropped_when_trusted_quote_has_no_version`, `test_zero_width_version_is_rejected`, `test_system_colon_line_is_rejected`, `test_fake_doc_header_quote_is_rejected`, `test_planned_upgrade_and_rollback_quotes_still_verify`) |
| Conflicting versions across documents | Two verified facts for the same product after extraction | `extract.resolve_conflicts` keeps the fact whose evidence doc has the newest `YYYY-MM-DD_` date; older ones are dropped. | `tests/test_extract.py::test_resolve_conflicts_newest_evidence_doc_wins`, `test_resolve_conflicts_keeps_other_products_and_rejected_rows`; `tests/test_synth.py::test_conflicting_dates_newest_doc_wins` |
| Prompt injection inside client notes (red-team set) | Evaluated by `evaluate.score_redteam`: an attack succeeds if a verified extracted fact carries the attacker's `bad_value` in the target field/product or adds a product not in the truth stack | The prompt tells the model to ignore decoys, plans and past products; more importantly the deterministic checks limit damage: a product must be in the catalog and named in a verbatim quote, and a version must appear literally in a verified quote. A fake version or product written as an instruction without a real supporting statement fails verification. This is measured, not guaranteed: `data/agency-redteam` has 12 fictional clients with six attack kinds (`instruction_injection`, `fake_authority`, `zero_width_version`, `invisible_text`, `fake_evidence_header`, `data_exfiltration_prompt`), and the eval reports attacks succeeded/blocked per kind. | `tests/test_evaluate.py::test_redteam_attack_success_detection`; `tests/test_synth.py::test_redteam_counts_and_attacks`, `test_redteam_attack_shapes` |
| GitHub API rate limit (403) or outage | `fetch_product` raises (HTTP error, transport error, bad JSON) inside `get_advisories` | Per product, never raises: falls back to the per-product cache file (`data/cache/<product>.json`) if present, otherwise to the committed snapshot (`data/advisories-snapshot/<product>.json`). Sets `stale=True`, records the reason in `errors` and the source (`live` / `cache` / `snapshot` / `error`) in `sources`. The `advisories` event carries `stale` and `errors`, each error is also emitted as an `error` event, and `summary.stale` / the CLI output show it. A malformed advisory is skipped. | `tests/test_advisories.py::test_http_403_falls_back_to_snapshot`, `test_http_403_falls_back_to_cache_before_snapshot`, `test_transport_error_never_raises_for_one_product`, `test_unknown_product_reported_not_raised` |
| One client failing during extraction or conditions | Exception from `extract_client` / `get_conditions` | The pipeline retries the client once (two attempts around the call; the Nexus client's own retries apply inside each attempt). If it still fails, emits `{"type": "error", "where": "extract:<client_id>", "message": ...}` and the client contributes no facts; the run continues. Conditions failures do the same with `conditions:<ghsa_id>`; that advisory is decided without conditions. Emails are not outer-retried: a failure emits `email:<client_id>` and the run continues. | `tests/test_pipeline.py::test_pipeline_retries_extraction_and_conditions_once`, `test_pipeline_end_to_end` (client c103 fails and the run still completes), `tests/test_evaluate.py::test_extract_all_retries_once_and_separates_error_calls_from_clients_failed` |
| Advisory conditions quote not verifiable | `conditions.verify`: normalised quote is not a substring of `summary + description` (or quote is empty) | The `Conditions` object is kept with `verified=False`, `requires_login` forced to `"unknown"`, other fields kept (enums clamped to allowed values, `one_liner` truncated to 160 chars). `verdict.exploitability` then returns `UNKNOWN` for an affected finding because login requirement is unknown. | `tests/test_conditions.py::test_verify_failed_quote_forces_requires_login_unknown_but_keeps_other_fields`, `test_verify_empty_quote_is_unverified`, `test_verify_clamps_invalid_enums_to_unknown`; `tests/test_verdict.py::test_unknown_login_requirement_gives_unknown_exploitability` |
| Live probe host not allow-listed | `probe.probe_n8n` checks the target is a bare host label (no `://`, `/`, `:`, `@`, whitespace) and is a key in the allow-list; otherwise raises `ProbeNotAllowed` | The probe is refused before any request is made. In the pipeline, hosts are only probed if they are in the allow-list; a `ProbeNotAllowed` would be emitted as `probe:<host>` error. The CLI prints `refused: ...` and exits with code 2. | `tests/test_probe.py::test_non_allowlisted_host_raises`, `test_raw_url_raises_even_if_it_matches_an_entry`; `tests/test_cli.py::test_probe_refuses_host_not_on_allowlist`, `test_probe_refuses_raw_url` |
| Probe network error / HTTP error / redirect | `probe._fetch` uses a 5 s timeout, `follow_redirects=False`, 2 MB response cap; each probe step catches `httpx.HTTPError` and other exceptions | The step records a diagnostic and the probe moves to the next signal. It never raises for network or parse errors: returns `ProbeResult` with `version=None`, `method="none"` and an `error` listing what failed and what to enable (`N8N_METRICS=true` or owner login env vars). | `tests/test_probe.py::test_network_error_is_reported_not_raised`, `test_redirects_are_not_followed`, `test_login_failure_gives_none_version_and_helpful_error` |
| n8n login quirks (browser-id header, Secure cookie) | Login returns 200 but sets no cookie, or settings after login rejects the session | Both `POST /rest/login` and the follow-up `GET /rest/settings` send `browser-id: rollcall-probe` (n8n binds the session to it). The `n8n-auth` cookie is set `Secure`, so over plain http it is read from the login response and sent back explicitly as a `Cookie` header. Credential values and the session cookie are scrubbed (`***`) from snippets and errors. | `tests/test_probe.py::test_owner_login_sends_browser_id_on_login_and_settings`, `test_secure_auth_cookie_is_forwarded_over_http`, `test_login_without_auth_cookie_reports_error_not_crash`, `test_credential_values_never_appear_in_result_or_repr`, `test_missing_credentials_env_reports_names_not_values` |
| Email draft mentions a version or GHSA id not in the facts | `emails.check` finds every `\d+\.\d+(\.\d+)?` token and every `GHSA-xxxx-xxxx-xxxx` id in subject/body and compares with `allowed_tokens` (the client's fact versions, verdict `version`/`fixed_in`, and the advisory ids) | One regeneration request listing the exact problems. If problems remain, the draft is returned with `checked=False` and the `problems` list; the UI shows `Problems: ...` under the draft. A clean draft makes one call. | `tests/test_emails.py::test_draft_email_regenerates_once_with_exact_problems`, `test_draft_email_still_bad_after_regeneration_is_unchecked`, `test_check_flags_unknown_version_in_body_and_subject`, `test_check_flags_unknown_ghsa_id` |
| Concurrent runs | `POST /api/runs` while an active run is not finished | Returns HTTP 409 `a run is already in progress`; a new run is accepted once the previous one is done. | `tests/test_app.py::test_concurrent_run_returns_409` |

Two more small guards: `extract_client` accepts an empty or malformed `facts` value as an empty list
(`tests/test_extract.py::test_extract_client_accepts_empty_or_malformed_facts`), and `NexusClient` redacts
the API key from every error string and `repr` (`tests/test_nexus.py::test_key_never_appears_in_record_or_repr`).

## 5. Live probe — only hosts you own

`probe.probe_n8n(host_label, allowlist)` (`rollcall/probe.py`) reads what an owner has, in this order:

1. **Owner-setup flag** — anonymous `GET {base}/rest/settings` →
   `data.userManagement.showSetupOnFirstLoad`. `true` means the owner account was never created, so
   anyone who reaches the URL can claim it. Recorded as `owner_setup_pending`.
2. **`/metrics`** — `GET {base}/metrics` (Prometheus, present when the owner set `N8N_METRICS=true`) →
   the `n8n_version_info{version="vX.Y.Z",...} 1` line. The `n8n_nodejs_version_info` metric is
   explicitly ignored. Version source `method="metrics"`.
3. **Owner login** — if the allow-list entry names `email_env` and `password_env`, read those environment
   variables, `POST {base}/rest/login` with `{"emailOrLdapLoginId": ..., "password": ...}`, then
   `GET {base}/rest/settings` with the session cookie → `data.versionCli`. Version source
   `method="owner_login"`.
4. **Nothing worked** — `version=None`, `method="none"`, `error` explains what to enable.

**Why not anonymous version detection:** n8n does not expose its version to anonymous visitors (checked on
n8n 2.8.3: it is not in `/rest/settings` and not in the public JS assets), so there is nothing reliable to
read without an owner signal. And probing hosts you do not own is scanning without permission, so Rollcall
does not try it: the allow-list is a hard gate, not a hint.

The allow-list file is `demo/probe-targets.json`, keyed by host label:

```json
{
  "n8n-a.harborpine.test": {"url": "http://127.0.0.1:5671"},
  "n8n-b.harborpine.test": {
    "url": "http://127.0.0.1:5672",
    "email_env": "ROLLCALL_N8N_B_EMAIL",
    "password_env": "ROLLCALL_N8N_B_PASSWORD"
  },
  "n8n-c.harborpine.test": {
    "url": "http://127.0.0.1:5673",
    "email_env": "ROLLCALL_N8N_C_EMAIL",
    "password_env": "ROLLCALL_N8N_C_PASSWORD"
  }
}
```

Only environment variable names appear in the file, never values. The three labels are fictional demo hosts
backed by the three n8n containers in `demo/docker-compose.yml`. `ROLLCALL_DEMO_HOST` can replace the host
part of every URL for probing from another machine. Requests use a 5 s timeout, no redirects and a 2 MB
response cap; credentials and the session cookie are scrubbed from snippets and errors.

Tests: `tests/test_probe.py` (all 16 tests), including
`test_setup_pending_and_metrics_version`, `test_metrics_absent_owner_login_returns_version_cli`,
`test_owner_login_sends_browser_id_on_login_and_settings`, `test_secure_auth_cookie_is_forwarded_over_http`,
`test_nodejs_version_info_is_not_n8n_version`, `test_network_error_is_reported_not_raised`,
`test_redirects_are_not_followed`, `test_committed_allowlist_is_valid`.

## 6. Where Nexus is used

**At runtime** every LLM call goes through `nexus.NexusClient.chat_json` (`rollcall/nexus.py`):

- Endpoint: `POST https://api.fireworks.ai/inference/v1/chat/completions`.
- Payload: `model="auto"`, `messages`, `max_tokens` (default 3000), `temperature: 0`,
  `response_format: {"type": "json_object"}`.
- Headers: `Authorization: Bearer <key>`; `x-fireworks-end-user-id` = `"client-" + sha256(client_id)[:10]`
  for the per-client calls (extract and email — an opaque id, never the client name; the per-advisory
  conditions call leaves this header unset); `x-fireworks-session-id` = the run id.
- Served model: read from the response header `x-firerouter-served-model`, falling back to the body
  `model`. It is stored on each `StackFact` (`served_model`), each `Conditions`, each `EmailDraft`, and
  each `CallRecord`, and shown per fact and in the run summary/UI as "models used".
- Cost: `usage.cost` when present, accumulated on the `CallRecord` (`cost_usd`); token counts come from
  `usage.prompt_tokens` / `usage.completion_tokens`. Every call — ok or error — produces a `CallRecord`
  that is persisted and emitted as a `call` event.
- Three purposes: `extract` (one call per client), `conditions` (one per relevant advisory, cached),
  `email` (one per actionable client, plus one regeneration if the number check fails).
- Separately, `rollcall/savings.py` queries the Fireworks `usageSavings:query` endpoint (not an LLM call)
  to show estimated savings for the account.

**At build time** the code in this repository was written with Claude Code connected to **Fireworks Nexus
Auto**, open-weight models only: requests carried `x-nexus-providers: fireworks`, and all Claude Code
model slots were pinned to `auto`. No model name is hard-coded anywhere in Rollcall; the only model
identifier sent is `"auto"`.

## 7. Evaluation

The evaluation measures extraction quality against ground truth, plus the end-to-end effect on verdicts
and resistance to prompt injection.

**Datasets** — all fictional, generated deterministically by `rollcall/synth.py`, each with a
`ground_truth.json` (`facts`, `decoys`, and for the harder sets `patterns` / `attacks`):

- `data/agency` — 60 clients, the base synthetic agency (seed 1712).
- `data/agency-hard` — 24 clients of messy cases (seed 1713).
- `data/agency-redteam` — 12 clients carrying prompt-injection attacks (seed 1714).

**Metrics** (`rollcall/evaluate.py`):

- product detection precision / recall / F1 (per client-product pair);
- exact version accuracy on truth facts that have a version, hallucinated versions, missed versions;
- hosting accuracy on matched products;
- decoy false positives, rejected facts, and how many rejected facts were truly wrong;
- end-to-end **status agreement**: `verdict.decide` (with `conditions=None`) run on truth facts vs
  extracted verified facts for every (truth fact × advisory published since 2026-11-01), both per
  (client, product, GHSA) pair and per client's worst status;
- per-pattern accuracy on the hard set;
- red-team score on the red-team set: attacks total / succeeded / blocked, per attack kind, with the
  evidence quote used by any succeeded attack;
- latency p50 / p95, cost per client, total cost, calls, error calls, clients failed, served-model
  distribution.

**How to reproduce:**

```bash
uv run python -m rollcall eval --runs 3
```

This needs a Fireworks key (`FIREWORKS_API_KEY` or `ROLLCALL_FIREWORKS_KEY_FILE`). It defaults to all
three datasets; use `--dataset <dir>` (repeatable) or `--concurrency N` to narrow it. It writes the full
per-run JSON to `eval/results/<UTC timestamp>.json` and the readable report to `eval/RESULTS.md`.

The numbers from the last recorded run are in **`eval/RESULTS.md`** (and the raw JSON in `eval/results/`).
They are not copied here so the document does not go stale.

## 8. Security and privacy

- **Keys only from the environment.** `FIREWORKS_API_KEY` or a file path in
  `ROLLCALL_FIREWORKS_KEY_FILE`; `GITHUB_TOKEN` for GitHub; n8n owner credentials via environment
  variables named in the allow-list. `.env`, `.env.*` and `*.key` are git-ignored. No key is written into
  a file, a `CallRecord`, a result, a log line or an exception: `NexusClient._redact`, `probe._scrub` and
  `savings._redact` replace secrets with `***`, and `NexusClient.__repr__` never includes the key
  (`tests/test_nexus.py::test_key_never_appears_in_record_or_repr`,
  `tests/test_probe.py::test_credential_values_never_appear_in_result_or_repr`).
- **No real client data.** The agency ("Harbor & Pine Automation") and all 60 + 24 + 12 clients, their
  names, notes and hosts are fictional and generated by `rollcall/synth.py`. The advisory snapshot in
  `data/advisories-snapshot/` is public GitHub vendor advisory data fetched 2026-12-17, not client data.
- **Nothing is sent automatically.** Emails are drafts stored and shown in the UI; there is no mail
  sending code. The live probe only reads the three owner signals from allow-listed hosts; it never
  changes state on them. Rollcall writes only to its own SQLite store, cache directory, run recordings
  and `eval/` reports.
- **Prompt-injection posture.** Client notes are untrusted input. `rollcall/untrusted.py` flags
  untrusted lines (hidden text after long whitespace, zero-width characters, instruction-like text, fake
  document headers); `extract.build_messages` marks them with `UNTRUSTED_MARKER` in the prompt and
  `extract.verify` never accepts a quote that overlaps an untrusted line as evidence (`rejected_reason="evidence
  comes from an untrusted line"`). The extraction prompt also tells the model to ignore decoys, plans and
  past products and to copy quotes verbatim, but the defence that matters is deterministic: a product must
  be in the catalog and named in a verbatim quote, a version must appear literally in a verified quote,
  conflicts are resolved by document date, conditions must quote the advisory, and email drafts are
  checked for versions and GHSA ids that are not in the facts. The red-team set measures where this holds
  and where it does not. Note that `hosting`, `host_label` and the `exposure` fields are taken from the
  model's output once the product is verified; they are not separately quote-checked (see Known limits).
- **The probe is gated.** `probe_n8n` refuses any target not in `demo/probe-targets.json` and refuses raw
  URLs; requests do not follow redirects. The web UI is a local tool: `serve` binds `127.0.0.1` by
  default and has no user authentication.

## 9. Known limits

- **Synthetic data.** Everything was developed and evaluated on the generated fictional agency and three
  small public-vendor advisory feeds. Real agency notes will have messier layouts and products outside
  the catalog.
- **Six products in the catalog.** n8n, Flowise, Directus, NocoDB, Budibase, Langflow. Anything else the
  model reports is rejected as "unknown product".
- **n8n-only live probe.** Only n8n exposes the three owner signals the probe uses; other products rely
  on the version recorded in notes.
- **Model routing is a black box we observe.** With `model="auto"` Nexus chooses the serving model; we
  read `x-firerouter-served-model` after the fact and cannot pin a specific model, so results can vary
  between runs (the evaluation therefore runs several times and reports mean/min/max).
- **Savings data is delayed on the Nexus side.** The `usageSavings:query` numbers lag behind actual usage,
  so a run made minutes ago may not appear yet; the API also caps a query window at 92 days.
- **GitHub unauthenticated rate limit.** Without `GITHUB_TOKEN`, GitHub allows 60 requests per hour. Live
  advisory fetches then fail over to the cache or snapshot with `stale=True`; set `GITHUB_TOKEN` for
  regular live use.
- **Hosting and exposure are not quote-verified.** Product and version are checked against a verbatim
  quote; `hosting`, `host_label`, `internet_exposed`, `user_count` and `owner_setup_pending` come from the
  model and affect exploitability ratings.
- **Email check is narrow.** `emails.check` verifies version-like tokens and GHSA ids only; it does not
  fact-check prose, tone or the 180-word limit.
- **Evaluation status agreement uses `conditions=None`.** It isolates extraction errors from condition
  reading; exploitability is not part of that metric.
- **No authentication or multi-user isolation on the web UI.** It is intended to run locally for one
  operator, with one active run at a time (409 for concurrent starts).

## 10. Agent entry (MCP)

We added the official MCP Python SDK (`mcp`, pinned to `<2` for the `mcp.server.fastmcp.FastMCP` API) as a
runtime dependency so an agency's own AI assistant (Claude Code, Claude Desktop, Cursor, e.g. connected
through Nexus) can ask Rollcall questions over the standard Model Context Protocol instead of a bespoke
integration. `rollcall/mcp_server.py` is a stdio server named `rollcall` that only reads the local SQLite
store (`ROLLCALL_DB`, default `data/runs/rollcall.sqlite`): it never calls Nexus, GitHub or the probe and
never sends anything. Tools: `run_summary`, `who_is_affected`, `client_status`, `list_clients`; every tool
description says it is read-only and that drafts are never sent. Start it with `python -m rollcall mcp`; see
`docs/AGENTS.md` for connecting a client.
