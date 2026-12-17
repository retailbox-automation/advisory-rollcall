"""SQLite persistence for runs, facts, advisories, conditions, verdicts, calls and emails.

Each model is stored as a JSON column plus key columns for filtering. Uses only
the standard library sqlite3 module.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

from .models import (
    Advisory,
    CallRecord,
    Conditions,
    EmailDraft,
    StackFact,
    Verdict,
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    created_at TEXT,
    data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS facts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id TEXT NOT NULL,
    product TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS advisories (
    ghsa_id TEXT PRIMARY KEY,
    product TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS conditions (
    ghsa_id TEXT PRIMARY KEY,
    updated_at TEXT,
    data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS verdicts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id TEXT NOT NULL,
    product TEXT NOT NULL,
    ghsa_id TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS calls (
    call_id TEXT PRIMARY KEY,
    run_id TEXT,
    purpose TEXT NOT NULL,
    client_id TEXT,
    ghsa_id TEXT,
    created_at TEXT,
    data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS emails (
    client_id TEXT PRIMARY KEY,
    data TEXT NOT NULL
);
"""


def _dump(model: Any) -> str:
    return json.dumps(model.model_dump(mode="json"))


class Store:
    """SQLite store. ``path`` may be a file path or ``:memory:``."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    # -- generic helpers ---------------------------------------------------

    def _exec(self, sql: str, params: tuple) -> None:
        with self._lock:
            self._conn.execute(sql, params)
            self._conn.commit()

    def _query(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    @staticmethod
    def _load(model_cls: type, row: sqlite3.Row) -> Any:
        return model_cls.model_validate(json.loads(row["data"]))

    # -- runs (the Run model arrives with the pipeline; store plain dicts) --

    def save_run(self, run_id: str, data: dict, *, created_at: str | None = None) -> None:
        self._exec(
            "INSERT OR REPLACE INTO runs (run_id, created_at, data) VALUES (?, ?, ?)",
            (run_id, created_at, json.dumps(data)),
        )

    def list_runs(self) -> list[dict]:
        rows = self._query("SELECT data FROM runs ORDER BY rowid")
        return [json.loads(row["data"]) for row in rows]

    # -- facts --------------------------------------------------------------

    def save_fact(self, fact: StackFact) -> None:
        self._exec(
            "INSERT INTO facts (client_id, product, data) VALUES (?, ?, ?)",
            (fact.client_id, fact.product, _dump(fact)),
        )

    def list_facts(self, *, client_id: str | None = None, product: str | None = None) -> list[StackFact]:
        sql, params = "SELECT data FROM facts WHERE 1=1", []
        if client_id is not None:
            sql += " AND client_id = ?"
            params.append(client_id)
        if product is not None:
            sql += " AND product = ?"
            params.append(product)
        return [self._load(StackFact, row) for row in self._query(sql + " ORDER BY id", tuple(params))]

    # -- advisories -----------------------------------------------------------

    def save_advisory(self, advisory: Advisory) -> None:
        self._exec(
            "INSERT OR REPLACE INTO advisories (ghsa_id, product, data) VALUES (?, ?, ?)",
            (advisory.ghsa_id, advisory.product, _dump(advisory)),
        )

    def list_advisories(self, *, product: str | None = None) -> list[Advisory]:
        if product is None:
            rows = self._query("SELECT data FROM advisories ORDER BY ghsa_id")
        else:
            rows = self._query("SELECT data FROM advisories WHERE product = ? ORDER BY ghsa_id", (product,))
        return [self._load(Advisory, row) for row in rows]

    def get_advisory(self, ghsa_id: str) -> Advisory | None:
        rows = self._query("SELECT data FROM advisories WHERE ghsa_id = ?", (ghsa_id,))
        return self._load(Advisory, rows[0]) if rows else None

    # -- conditions -----------------------------------------------------------

    def save_conditions(self, conditions: Conditions, *, advisory_updated_at: str | None = None) -> None:
        """Cache conditions keyed by ghsa_id plus the advisory's updated_at (cache invalidation)."""
        self._exec(
            "INSERT OR REPLACE INTO conditions (ghsa_id, updated_at, data) VALUES (?, ?, ?)",
            (conditions.ghsa_id, advisory_updated_at, _dump(conditions)),
        )

    def get_conditions(self, ghsa_id: str, advisory_updated_at: str | None = None) -> Conditions | None:
        """Latest conditions for an advisory; None if absent or cached for an older advisory."""
        if advisory_updated_at is None:
            rows = self._query(
                "SELECT data FROM conditions WHERE ghsa_id = ? ORDER BY rowid DESC LIMIT 1", (ghsa_id,)
            )
        else:
            rows = self._query(
                "SELECT data FROM conditions WHERE ghsa_id = ? AND updated_at = ?", (ghsa_id, advisory_updated_at)
            )
        return self._load(Conditions, rows[0]) if rows else None

    def list_conditions(self, *, ghsa_id: str | None = None) -> list[Conditions]:
        if ghsa_id is None:
            rows = self._query("SELECT data FROM conditions ORDER BY ghsa_id")
        else:
            rows = self._query("SELECT data FROM conditions WHERE ghsa_id = ?", (ghsa_id,))
        return [self._load(Conditions, row) for row in rows]

    # -- verdicts ---------------------------------------------------------------

    def save_verdict(self, verdict: Verdict) -> None:
        self._exec(
            "INSERT INTO verdicts (client_id, product, ghsa_id, data) VALUES (?, ?, ?, ?)",
            (verdict.client_id, verdict.product, verdict.ghsa_id, _dump(verdict)),
        )

    def list_verdicts(
        self, *, client_id: str | None = None, product: str | None = None
    ) -> list[Verdict]:
        sql, params = "SELECT data FROM verdicts WHERE 1=1", []
        if client_id is not None:
            sql += " AND client_id = ?"
            params.append(client_id)
        if product is not None:
            sql += " AND product = ?"
            params.append(product)
        return [self._load(Verdict, row) for row in self._query(sql + " ORDER BY id", tuple(params))]

    # -- calls --------------------------------------------------------------------

    def save_call(self, call: CallRecord) -> None:
        self._exec(
            "INSERT OR REPLACE INTO calls (call_id, run_id, purpose, client_id, ghsa_id, created_at, data)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                call.call_id,
                call.run_id,
                call.purpose,
                call.client_id,
                call.ghsa_id,
                call.created_at.isoformat(),
                _dump(call),
            ),
        )

    def list_calls(self, *, run_id: str | None = None, purpose: str | None = None) -> list[CallRecord]:
        sql, params = "SELECT data FROM calls WHERE 1=1", []
        if run_id is not None:
            sql += " AND run_id = ?"
            params.append(run_id)
        if purpose is not None:
            sql += " AND purpose = ?"
            params.append(purpose)
        return [self._load(CallRecord, row) for row in self._query(sql + " ORDER BY rowid", tuple(params))]

    # -- emails ----------------------------------------------------------------------

    def save_email(self, email: EmailDraft) -> None:
        self._exec(
            "INSERT OR REPLACE INTO emails (client_id, data) VALUES (?, ?)",
            (email.client_id, _dump(email)),
        )

    def list_emails(self, *, client_id: str | None = None) -> list[EmailDraft]:
        if client_id is None:
            rows = self._query("SELECT data FROM emails ORDER BY client_id")
        else:
            rows = self._query("SELECT data FROM emails WHERE client_id = ?", (client_id,))
        return [self._load(EmailDraft, row) for row in rows]

    # -- lifecycle ---------------------------------------------------------------------

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
