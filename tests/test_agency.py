"""Agency loader tests — build small fictional client folders in a temp dir."""

import json
from datetime import date

from rollcall.agency import load_agency


def test_load_agency_reads_folders_docs_and_ground_truth(tmp_path):
    c001 = tmp_path / "c001_brightline-dental"
    c001.mkdir()
    (c001 / "2026-11-03_email.txt").write_text("We run n8n 2.41.5.", encoding="utf-8")
    (c001 / "2026-10-01_notes.txt").write_text("Notes about n8n.", encoding="utf-8")
    (c001 / "README.md").write_text("ignored", encoding="utf-8")

    c002 = tmp_path / "c002_harbor_books"
    c002.mkdir()
    (c002 / "2026-09-12_chat.txt").write_text("Chat about Flowise.", encoding="utf-8")
    (c002 / "undated_memo.txt").write_text("No date prefix.", encoding="utf-8")
    (c002 / "2026-09-13_weird.txt").write_text("Unknown kind.", encoding="utf-8")

    (tmp_path / "ground_truth.json").write_text(
        json.dumps({"c001": {"name": "Brightline Dental Studio", "facts": [], "decoys": []}}),
        encoding="utf-8",
    )

    clients = load_agency(tmp_path)
    assert [c.client_id for c in clients] == ["c001", "c002"]

    first = clients[0]
    assert first.name == "Brightline Dental Studio"  # from ground_truth.json
    assert [d.doc_id for d in first.docs] == ["2026-10-01_notes.txt", "2026-11-03_email.txt"]
    assert first.docs[0].date == date(2026, 10, 1)
    assert first.docs[0].kind == "notes"
    assert first.docs[1].kind == "email"
    assert first.docs[1].text == "We run n8n 2.41.5."

    second = clients[1]
    assert second.name == "Harbor Books"  # slug title-cased when no ground truth
    by_id = {d.doc_id: d for d in second.docs}
    assert by_id["2026-09-12_chat.txt"].date == date(2026, 9, 12)
    assert by_id["2026-09-12_chat.txt"].kind == "chat"
    assert by_id["undated_memo.txt"].date is None
    assert by_id["undated_memo.txt"].kind == "other"
    assert by_id["2026-09-13_weird.txt"].kind == "other"


def test_load_agency_missing_dir_returns_empty(tmp_path):
    assert load_agency(tmp_path / "nope") == []
