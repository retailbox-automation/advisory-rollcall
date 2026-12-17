"""Load the agency's client folders from disk into ``Client`` models.

Layout: ``<dir>/<client_id>_<slug>/YYYY-MM-DD_<kind>.txt`` plus an optional ``ground_truth.json``
mapping ``client_id`` to ``{"name": ..., "facts": [...], "decoys": [...]}``.
"""

from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path

from .models import Client, Doc

DOC_KINDS = {"notes", "email", "invoice", "compose", "chat"}
_DATE_PREFIX_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})_(.+)$")


def _parse_date(prefix: str) -> date | None:
    try:
        return date.fromisoformat(prefix)
    except ValueError:
        return None


def _doc_from_path(path: Path) -> Doc:
    stem = path.stem
    match = _DATE_PREFIX_RE.match(stem)
    if match:
        doc_date = _parse_date(match.group(1))
        raw_kind = match.group(2).strip().lower()
    else:
        doc_date = None
        raw_kind = stem.strip().lower()
    kind = raw_kind if raw_kind in DOC_KINDS else "other"
    return Doc(doc_id=path.name, date=doc_date, kind=kind, text=path.read_text(encoding="utf-8"))


def _name_from_slug(slug: str) -> str:
    words = re.split(r"[_\-]+", slug.strip())
    return " ".join(word[:1].upper() + word[1:] for word in words if word)


def _load_ground_truth(directory: Path) -> dict:
    path = directory / "ground_truth.json"
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def load_agency(dir: str | Path) -> list[Client]:
    """Read every ``<client_id>_<slug>/`` folder under ``dir``, sorted by folder name."""
    root = Path(dir)
    if not root.is_dir():
        return []
    ground_truth = _load_ground_truth(root)
    clients: list[Client] = []
    for folder in sorted(root.iterdir(), key=lambda p: p.name):
        if not folder.is_dir() or folder.name.startswith("."):
            continue
        client_id, sep, slug = folder.name.partition("_")
        if not sep or not client_id or not slug:
            continue
        docs = [_doc_from_path(p) for p in sorted(folder.glob("*.txt"), key=lambda p: p.name)]
        truth = ground_truth.get(client_id)
        name = None
        if isinstance(truth, dict):
            candidate = truth.get("name")
            if isinstance(candidate, str) and candidate.strip():
                name = candidate.strip()
        if not name:
            name = _name_from_slug(slug)
        clients.append(Client(client_id=client_id, name=name, docs=docs))
    return clients
