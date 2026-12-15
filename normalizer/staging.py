"""SQLite (WAL mode) staging store between sensors and the ingest webhook.

Tables:
  events      - validated telemetry events waiting to ship (or already shipped)
  artifacts   - .har / screenshot files and whether the backend confirmed them
  ingest_offsets - how far each JSONL capture file has been read
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

from pydantic import BaseModel

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    event_id    TEXT PRIMARY KEY,
    event_type  TEXT NOT NULL,
    timestamp   TEXT NOT NULL,
    body        TEXT NOT NULL,
    staged_at   TEXT NOT NULL,
    shipped_at  TEXT,
    attempts    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_events_pending ON events(shipped_at) WHERE shipped_at IS NULL;

CREATE TABLE IF NOT EXISTS artifacts (
    path        TEXT PRIMARY KEY,
    kind        TEXT NOT NULL,
    sha256      TEXT NOT NULL,
    size        INTEGER NOT NULL,
    event_id    TEXT,
    staged_at   TEXT NOT NULL,
    uploaded_at TEXT,
    deleted_at  TEXT
);

CREATE TABLE IF NOT EXISTS ingest_offsets (
    path    TEXT PRIMARY KEY,
    offset  INTEGER NOT NULL
);
"""


def _utcnow() -> str:
    return datetime.now(UTC).isoformat()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class StagingStore:
    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=30, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute("PRAGMA busy_timeout=30000")
        self._conn.executescript(_SCHEMA)

    # ------------------------------------------------------------------ utils
    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            else:
                self._conn.execute("COMMIT")

    def journal_mode(self) -> str:
        return self._conn.execute("PRAGMA journal_mode").fetchone()[0]

    def close(self) -> None:
        self._conn.close()

    # ----------------------------------------------------------------- events
    def stage_event(self, event: BaseModel) -> bool:
        """Insert an event. Returns False if it was already staged (idempotent)."""
        data = json.loads(event.model_dump_json())
        with self._tx() as c:
            cur = c.execute(
                "INSERT OR IGNORE INTO events(event_id, event_type, timestamp, body, staged_at) VALUES (?,?,?,?,?)",
                (data["event_id"], data["event_type"], data["timestamp"], json.dumps(data), _utcnow()),
            )
            return cur.rowcount == 1

    def pending_events(self, limit: int = 500) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT body FROM events WHERE shipped_at IS NULL ORDER BY timestamp LIMIT ?", (limit,)
            ).fetchall()
        return [json.loads(r["body"]) for r in rows]

    def mark_shipped(self, event_ids: list[str]) -> None:
        if not event_ids:
            return
        now = _utcnow()
        with self._tx() as c:
            c.executemany("UPDATE events SET shipped_at=? WHERE event_id=?", [(now, e) for e in event_ids])

    def record_attempt(self, event_ids: list[str]) -> None:
        with self._tx() as c:
            c.executemany("UPDATE events SET attempts=attempts+1 WHERE event_id=?", [(e,) for e in event_ids])

    def purge_shipped_before(self, cutoff: datetime) -> int:
        with self._tx() as c:
            cur = c.execute("DELETE FROM events WHERE shipped_at IS NOT NULL AND shipped_at < ?", (cutoff.isoformat(),))
            return cur.rowcount

    def count_events(self, *, shipped: bool | None = None) -> int:
        q = "SELECT COUNT(*) FROM events"
        if shipped is True:
            q += " WHERE shipped_at IS NOT NULL"
        elif shipped is False:
            q += " WHERE shipped_at IS NULL"
        with self._lock:
            return self._conn.execute(q).fetchone()[0]

    # -------------------------------------------------------------- artifacts
    def register_artifact(self, path: Path, kind: str, event_id: str | None = None) -> str:
        path = Path(path)
        digest = sha256_file(path)
        with self._tx() as c:
            c.execute(
                """INSERT INTO artifacts(path, kind, sha256, size, event_id, staged_at) VALUES (?,?,?,?,?,?)
                   ON CONFLICT(path) DO UPDATE SET sha256=excluded.sha256, size=excluded.size,
                   uploaded_at=CASE WHEN artifacts.sha256 = excluded.sha256 THEN artifacts.uploaded_at END""",
                (str(path), kind, digest, path.stat().st_size, event_id, _utcnow()),
            )
        return digest

    def is_artifact_registered(self, path: Path) -> bool:
        with self._lock:
            return self._conn.execute("SELECT 1 FROM artifacts WHERE path=?", (str(path),)).fetchone() is not None

    def pending_artifacts(self, limit: int = 50) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(
                "SELECT * FROM artifacts WHERE uploaded_at IS NULL AND deleted_at IS NULL ORDER BY staged_at LIMIT ?",
                (limit,),
            ).fetchall()

    def mark_artifact_uploaded(self, path: Path, sha256: str) -> None:
        """Only mark uploaded if the file still has the hash the backend confirmed."""
        with self._tx() as c:
            c.execute(
                "UPDATE artifacts SET uploaded_at=? WHERE path=? AND sha256=?", (_utcnow(), str(path), sha256)
            )

    def uploaded_undeleted_artifacts(self) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(
                "SELECT * FROM artifacts WHERE uploaded_at IS NOT NULL AND deleted_at IS NULL"
            ).fetchall()

    def mark_artifact_deleted(self, path: Path) -> None:
        with self._tx() as c:
            c.execute("UPDATE artifacts SET deleted_at=? WHERE path=?", (_utcnow(), str(path)))

    # ---------------------------------------------------------------- offsets
    def get_offset(self, path: Path) -> int:
        with self._lock:
            row = self._conn.execute("SELECT offset FROM ingest_offsets WHERE path=?", (str(path),)).fetchone()
        return row[0] if row else 0

    def set_offset(self, path: Path, offset: int) -> None:
        with self._tx() as c:
            c.execute(
                "INSERT INTO ingest_offsets(path, offset) VALUES (?,?) ON CONFLICT(path) DO UPDATE SET offset=excluded.offset",
                (str(path), offset),
            )


def retention_cutoff(days: int) -> datetime:
    return datetime.now(UTC) - timedelta(days=days)
