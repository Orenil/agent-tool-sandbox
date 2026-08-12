"""Tamper-evident audit log.

Every tool call is appended as a row whose hash incorporates the previous
row's hash -- the same hash-chaining construction git commits and blockchains
use. Altering or deleting any past row breaks the chain for every row after
it, so the log doesn't need to be trusted on its own word: `verify_chain()`
recomputes the whole chain and reports the first row that doesn't match.

Backed by SQLite here per the project's scope (no live Postgres in this
environment). To run this against Postgres in production: replace `_connect`
with a psycopg2/SQLAlchemy connection, keep the same table shape (SQLite's
`AUTOINCREMENT` becomes `SERIAL`/`GENERATED ALWAYS AS IDENTITY`), and the
chaining/verification logic is unchanged -- it's plain SQL either way.
"""
import sqlite3
import threading
import time
from typing import Optional, Tuple

from .hashing import content_hash
from .models import ToolCallResult

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    call_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    status TEXT NOT NULL,
    input_hash TEXT NOT NULL,
    output_hash TEXT NOT NULL,
    duration_ms REAL NOT NULL,
    created_at REAL NOT NULL,
    prev_hash TEXT NOT NULL,
    record_hash TEXT NOT NULL
);
"""

_COLUMNS = [
    "seq", "call_id", "tool_name", "status", "input_hash", "output_hash",
    "duration_ms", "created_at", "prev_hash", "record_hash",
]


def _record_hash(prev_hash: str, call_id: str, tool_name: str, status: str,
                  input_hash: str, output_hash: str, duration_ms: float, created_at: float) -> str:
    return content_hash({
        "prev_hash": prev_hash, "call_id": call_id, "tool_name": tool_name, "status": status,
        "input_hash": input_hash, "output_hash": output_hash,
        "duration_ms": duration_ms, "created_at": created_at,
    })


class AuditLog:
    def __init__(self, db_path: str = ":memory:"):
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.execute(SCHEMA)
        self.conn.commit()
        self._lock = threading.Lock()

    def _last_hash(self) -> str:
        row = self.conn.execute("SELECT record_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        return row[0] if row else "GENESIS"

    def record(self, result: ToolCallResult) -> dict:
        with self._lock:
            prev_hash = self._last_hash()
            created_at = time.time()
            record_hash = _record_hash(
                prev_hash, result.call_id, result.tool_name, result.status,
                result.input_hash, result.output_hash, result.duration_ms, created_at,
            )
            self.conn.execute(
                "INSERT INTO audit_log "
                "(call_id, tool_name, status, input_hash, output_hash, duration_ms, created_at, prev_hash, record_hash) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (result.call_id, result.tool_name, result.status, result.input_hash, result.output_hash,
                 result.duration_ms, created_at, prev_hash, record_hash),
            )
            self.conn.commit()
            return {"prev_hash": prev_hash, "record_hash": record_hash, "created_at": created_at}

    def all_records(self):
        rows = self.conn.execute(
            f"SELECT {','.join(_COLUMNS)} FROM audit_log ORDER BY seq ASC"
        ).fetchall()
        return [dict(zip(_COLUMNS, row)) for row in rows]

    def verify_chain(self) -> Tuple[bool, Optional[int]]:
        """Recomputes every record_hash from scratch and checks it against
        what's stored, and that each row's prev_hash matches the prior row's
        actual hash. Returns (True, None) if the chain is intact, or
        (False, seq) for the first row that's been tampered with."""
        expected_prev = "GENESIS"
        for row in self.all_records():
            recomputed = _record_hash(
                expected_prev, row["call_id"], row["tool_name"], row["status"],
                row["input_hash"], row["output_hash"], row["duration_ms"], row["created_at"],
            )
            if row["prev_hash"] != expected_prev or recomputed != row["record_hash"]:
                return False, row["seq"]
            expected_prev = row["record_hash"]
        return True, None
