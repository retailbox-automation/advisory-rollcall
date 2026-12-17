#!/usr/bin/env python3
"""Build the static, server-less replay site (for GitHub Pages).

Copies ``rollcall/static/`` and the recorded run into ``site/`` and rewrites ``index.html``:

* absolute ``/static/...`` paths become relative paths,
* ``static-replay.js`` is loaded before ``app.js`` so the unchanged app works without a backend,
* a note is added in the "sample data" area explaining this is a static replay.

Usage: ``python scripts/build_site.py [--out site]``
"""

from __future__ import annotations

import argparse
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATIC_SRC = ROOT / "rollcall" / "static"
RECORDING_SRC = ROOT / "demo" / "replay" / "demo-run.jsonl"
DEFAULT_OUT = ROOT / "site"

REPLAY_SCRIPT_TAG = '<script src="static-replay.js"></script>'
NOTE_HTML = (
    '<span class="pill pill-grey" id="static-replay-note">'
    "Replay of a recorded live run · Dec 17, 2026 · no backend, no key"
    "</span>"
)
REPLAY_PILL_RE = re.compile(r'[ \t]*<span[^>]*id="replay-pill"[^>]*>.*?</span>[ \t]*\n?')


def rewrite_index_html(html: str) -> str:
    """Make index.html work from a static site root."""
    # (a) /static/foo -> foo (relative to site root)
    html = html.replace("/static/", "")

    # The static build has its own note; hide the generic "replay of a recorded run" pill.
    html = REPLAY_PILL_RE.sub("", html)

    # (b) load the replay shim before app.js
    app_tag = '<script src="app.js"></script>'
    if REPLAY_SCRIPT_TAG not in html:
        if app_tag in html:
            html = html.replace(app_tag, f"  {REPLAY_SCRIPT_TAG}\n  {app_tag}", 1)
        else:
            html = html.replace("</body>", f"  {REPLAY_SCRIPT_TAG}\n</body>", 1)

    # (c) note in the "sample data" area
    sample_pill = '<span class="pill pill-grey">sample data</span>'
    if 'id="static-replay-note"' not in html and sample_pill in html:
        html = html.replace(sample_pill, f"{sample_pill}\n        {NOTE_HTML}", 1)
    return html


def build_site(
    out_dir: Path | None = None,
    static_dir: Path | None = None,
    recording: Path | None = None,
) -> Path:
    """Build the site into ``out_dir`` and return that path."""
    out = Path(out_dir) if out_dir is not None else DEFAULT_OUT
    src_static = Path(static_dir) if static_dir is not None else STATIC_SRC
    src_recording = Path(recording) if recording is not None else RECORDING_SRC

    if not (src_static / "index.html").is_file():
        raise FileNotFoundError(f"index.html not found in {src_static}")
    if not src_recording.is_file():
        raise FileNotFoundError(f"recording not found: {src_recording}")

    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)

    # Copy every static asset to the site root, and also under site/static/ in case anything
    # still asks for an absolute /static/ path.
    static_copy = out / "static"
    static_copy.mkdir()
    for path in sorted(src_static.iterdir()):
        if path.is_file():
            shutil.copy2(path, out / path.name)
            shutil.copy2(path, static_copy / path.name)

    index_path = out / "index.html"
    index_path.write_text(
        rewrite_index_html((src_static / "index.html").read_text(encoding="utf-8")),
        encoding="utf-8",
    )

    replay_dir = out / "replay"
    replay_dir.mkdir()
    shutil.copy2(src_recording, replay_dir / src_recording.name)
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the static replay site.")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="output directory (default: site/)")
    args = parser.parse_args(argv)
    out = build_site(args.out)
    print(f"Built static site in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
