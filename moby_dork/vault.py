"""SQLite-backed vault for compiled queries, with NDJSON export.

Stores one row per (hash_id, dialect): the raw query, canonical AST form, the
emitted output, and any diagnostics. Lives in its own table so it never
collides with the legacy ``cli.py`` ``dork_records`` table in the same file.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List, Optional

__all__ = [
    "DB_PATH",
    "connect",
    "save",
    "recent",
    "to_record",
    "get",
    "export_ndjson",
    "get_state",
    "set_state",
]

DB_PATH = Path(__file__).resolve().parent / "dork_vault.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS vault_records (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    hash_id      TEXT NOT NULL,
    dialect      TEXT NOT NULL,
    raw          TEXT NOT NULL,
    canonical    TEXT NOT NULL,
    emitted      TEXT NOT NULL,
    diagnostics  TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    UNIQUE(hash_id, dialect)
);
"""


_STATE_SCHEMA = """
CREATE TABLE IF NOT EXISTS app_state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def connect(db_path: Optional[Path | str] = None) -> sqlite3.Connection:
    con = sqlite3.connect(str(db_path or DB_PATH))
    con.row_factory = sqlite3.Row
    con.execute(_SCHEMA)
    con.execute(_STATE_SCHEMA)
    con.commit()
    return con


def get_state(con: sqlite3.Connection, key: str, default: Optional[str] = None) -> Optional[str]:
    row = con.execute("SELECT value FROM app_state WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_state(con: sqlite3.Connection, key: str, value: str) -> None:
    con.execute(
        "INSERT INTO app_state (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )
    con.commit()


def _dump(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def save(
    con: sqlite3.Connection,
    *,
    hash_id: str,
    raw: str,
    canonical: str,
    dialect: str,
    emitted: Any,
    diagnostics: Any,
) -> None:
    """Upsert one compiled record. ``emitted`` may be str or dict (ES DSL)."""
    con.execute(
        """
        INSERT INTO vault_records
            (hash_id, dialect, raw, canonical, emitted, diagnostics, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(hash_id, dialect) DO UPDATE SET
            raw=excluded.raw,
            canonical=excluded.canonical,
            emitted=excluded.emitted,
            diagnostics=excluded.diagnostics,
            created_at=excluded.created_at
        """,
        (
            hash_id,
            dialect,
            raw,
            canonical,
            _dump(emitted),
            _dump(list(diagnostics) if diagnostics else []),
            datetime.now(timezone.utc).isoformat(timespec="seconds"),
        ),
    )
    con.commit()


def recent(
    con: sqlite3.Connection,
    limit: int = 200,
    query_filter: str = "",
) -> List[sqlite3.Row]:
    """Rows newest-first, optionally filtered by raw-query or dialect substring."""
    sql = "SELECT * FROM vault_records"
    params: list = []
    if query_filter.strip():
        sql += " WHERE raw LIKE ? OR dialect LIKE ?"
        like = f"%{query_filter.strip()}%"
        params += [like, like]
    sql += " ORDER BY created_at DESC, id DESC LIMIT ?"
    params.append(limit)
    return con.execute(sql, params).fetchall()


def get(con: sqlite3.Connection, row_id: int) -> Optional[sqlite3.Row]:
    return con.execute("SELECT * FROM vault_records WHERE id = ?", (row_id,)).fetchone()


def to_record(row: sqlite3.Row) -> dict:
    """Row as a plain dict, with the JSON-encoded columns decoded."""
    rec = dict(row)
    try:
        rec["emitted"] = json.loads(rec["emitted"])
    except (json.JSONDecodeError, TypeError):
        pass
    try:
        rec["diagnostics"] = json.loads(rec["diagnostics"])
    except (json.JSONDecodeError, TypeError):
        rec["diagnostics"] = []
    return rec


def export_ndjson(con: sqlite3.Connection, path: Path | str) -> int:
    """Stream every record as newline-delimited JSON. Returns row count."""
    rows = con.execute(
        "SELECT * FROM vault_records ORDER BY created_at ASC, id ASC"
    ).fetchall()
    count = 0
    with open(path, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(to_record(r), separators=(",", ":")) + "\n")
            count += 1
    return count
