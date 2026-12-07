"""Persistent metadata-only event log and bounded recent latency summaries."""
import json
import math
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from statistics import median

from app.schemas import ChatResult


def timing(values: list[float]) -> dict[str, float | None]:
    if not values:
        return {'median_ms': None, 'p95_ms': None}
    return {'median_ms': round(median(values), 4),
            'p95_ms': round(sorted(values)[math.ceil(len(values) * .95) - 1], 4)}


class Audit:
    def __init__(self, path: Path):
        self.path = path

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=3)
        try:
            db.row_factory = sqlite3.Row
            with db:
                yield db
        finally:
            db.close()

    def initialize(self):
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self.connect() as db:
            db.execute('PRAGMA journal_mode=WAL')
            db.executescript('''
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY, request_id TEXT NOT NULL UNIQUE,
                timestamp TEXT NOT NULL, action TEXT NOT NULL, stage TEXT NOT NULL,
                risk_score INTEGER NOT NULL, detector_ids TEXT NOT NULL, reason TEXT NOT NULL,
                provider TEXT NOT NULL, latency_ms REAL NOT NULL, security_ms REAL NOT NULL,
                provider_called INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS benchmark (
                slot INTEGER PRIMARY KEY CHECK (slot = 1), report TEXT NOT NULL
            );''')

    def append(self, result: ChatResult):
        with self.connect() as db:
            db.execute('''INSERT INTO events (request_id,timestamp,action,stage,risk_score,detector_ids,
                reason,provider,latency_ms,security_ms,provider_called) VALUES (?,?,?,?,?,?,?,?,?,?,?)''',
                       (result.request_id, datetime.now(UTC).isoformat(), result.action, result.stage,
                        result.risk_score, json.dumps(sorted({f.detector_id for f in result.findings})),
                        result.reason, result.provider, result.latency_ms, result.security_ms,
                        result.provider_called))

    def logs(self, limit: int):
        with self.connect() as db:
            rows = db.execute('SELECT * FROM events ORDER BY id DESC LIMIT ?', (limit,)).fetchall()
        return [dict(row) | {'detector_ids': json.loads(row['detector_ids']),
                             'provider_called': bool(row['provider_called'])} for row in rows]

    def save_benchmark(self, report: dict):
        with self.connect() as db:
            db.execute('INSERT OR REPLACE INTO benchmark VALUES (1, ?)', (json.dumps(report),))

    def metrics(self):
        actions = dict.fromkeys(('ALLOW', 'SANITIZE', 'BLOCK', 'ERROR'), 0)
        with self.connect() as db:
            actions.update(dict(db.execute('SELECT action, count(*) FROM events GROUP BY action').fetchall()))
            rows = db.execute('SELECT latency_ms, security_ms FROM events ORDER BY id DESC LIMIT 500').fetchall()
            report = db.execute('SELECT report FROM benchmark WHERE slot=1').fetchone()
        return {'total': sum(actions.values()), 'actions': actions, 'latency_sample_size': len(rows),
                'latency': timing([r[0] for r in rows]), 'security_latency': timing([r[1] for r in rows]),
                'benchmark': json.loads(report[0]) if report else None}
