"""Bounded durable at-least-once delivery; stable event IDs permit deduplication."""
import json
import os
import sqlite3
from pathlib import Path


class Outbox:
    def __init__(self, path, limit=100000):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        try:
            descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o660)
        except FileExistsError:
            pass
        else:
            os.close(descriptor)
            os.chmod(path, 0o660)
        self.db = sqlite3.connect(path, timeout=30)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, stream TEXT, body TEXT)")
        self.db.execute("CREATE TABLE IF NOT EXISTS cursors (source TEXT PRIMARY KEY, value INTEGER)")
        self.limit = limit

    def append(self, stream, event):
        with self.db:
            if self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0] >= self.limit:
                raise RuntimeError("Outbox full: collection must be repaired; no silent evidence eviction")
            self.db.execute("INSERT OR IGNORE INTO events VALUES (?,?,?)",
                            (event["EventId"], stream, json.dumps(event, allow_nan=False)))

    def batch(self):
        return [(key, stream, json.loads(body)) for key, stream, body in
                self.db.execute("SELECT id,stream,body FROM events ORDER BY rowid LIMIT 100")]

    def ack(self, ids):
        with self.db:
            self.db.executemany("DELETE FROM events WHERE id=?", [(key,) for key in ids])

    def cursor(self, source):
        row = self.db.execute("SELECT value FROM cursors WHERE source=?", (source,)).fetchone()
        return row[0] if row else 0

    def append_audits(self, records, cursor):
        with self.db:
            count = self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            if count + len(records) > self.limit:
                raise RuntimeError("Outbox full: audit checkpoint not advanced")
            for record in records:
                self.db.execute("INSERT OR IGNORE INTO events VALUES (?,?,?)",
                                (record["EventId"], "Custom-TargetEvidence", json.dumps(record, allow_nan=False)))
            self.db.execute("INSERT OR REPLACE INTO cursors VALUES ('hmi',?)", (cursor,))
