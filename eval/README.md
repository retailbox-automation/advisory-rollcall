# Extraction evaluation

`uv run python -m rollcall eval --runs 3` runs Nexus Auto extraction over the 60 synthetic
clients, scores it against `data/agency/ground_truth.json`, writes the full per-run detail to
`eval/results/<UTC timestamp>.json`, and overwrites `eval/RESULTS.md` with a readable summary.

All data is synthetic: the agency (Harbor & Pine Automation) and its clients are fictional.
The model option is **Nexus Auto, open-weight only** (`model="auto"`).
