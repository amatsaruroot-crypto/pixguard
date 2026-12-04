"""Persistência local em SQLite: histórico de varreduras, linha de base de scripts e controle de alertas."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    store TEXT NOT NULL,
    started_at TEXT NOT NULL,
    status TEXT NOT NULL,
    max_severity TEXT,
    result_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_store ON scans(store, id DESC);
CREATE TABLE IF NOT EXISTS baselines (
    store TEXT PRIMARY KEY,
    approved_at TEXT NOT NULL,
    scripts_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts_sent (
    fingerprint TEXT NOT NULL,
    store TEXT NOT NULL,
    last_sent TEXT NOT NULL,
    PRIMARY KEY (fingerprint, store)
);
"""


class Store:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path)
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.close()

    # --------------------------------------------------- varreduras
    def save_scan(self, result: dict) -> int:
        cur = self.db.execute(
            "INSERT INTO scans(store, started_at, status, max_severity, result_json) VALUES (?,?,?,?,?)",
            (result["store"], result["started_at"], result["status"], result.get("max_severity"),
             json.dumps(result, ensure_ascii=False)),
        )
        self.db.commit()
        return int(cur.lastrowid)

    def history(self, store: str | None = None, limit: int = 20) -> list[dict]:
        q = "SELECT id, store, started_at, status, max_severity FROM scans"
        args: tuple = ()
        if store:
            q += " WHERE store = ?"
            args = (store,)
        q += " ORDER BY id DESC LIMIT ?"
        rows = self.db.execute(q, (*args, limit)).fetchall()
        return [dict(zip(("id", "store", "started_at", "status", "max_severity"), r)) for r in rows]

    def last_scan(self, store: str) -> dict | None:
        row = self.db.execute("SELECT result_json FROM scans WHERE store=? ORDER BY id DESC LIMIT 1", (store,)).fetchone()
        return json.loads(row[0]) if row else None

    # --------------------------------------------------- linha de base
    def get_baseline(self, store: str) -> list[dict] | None:
        row = self.db.execute("SELECT scripts_json FROM baselines WHERE store=?", (store,)).fetchone()
        return json.loads(row[0]) if row else None

    def set_baseline(self, store: str, scripts: list[dict]) -> None:
        self.db.execute(
            "INSERT INTO baselines(store, approved_at, scripts_json) VALUES (?,?,?) "
            "ON CONFLICT(store) DO UPDATE SET approved_at=excluded.approved_at, scripts_json=excluded.scripts_json",
            (store, datetime.now(timezone.utc).isoformat(timespec="seconds"), json.dumps(scripts)),
        )
        self.db.commit()

    # --------------------------------------------------- deduplicação de alertas
    def should_alert(self, store: str, fingerprint: str, realert_hours: int) -> bool:
        row = self.db.execute("SELECT last_sent FROM alerts_sent WHERE store=? AND fingerprint=?",
                              (store, fingerprint)).fetchone()
        if not row:
            return True
        last = datetime.fromisoformat(row[0])
        return datetime.now(timezone.utc) - last >= timedelta(hours=realert_hours)

    def mark_alerted(self, store: str, fingerprint: str) -> None:
        self.db.execute(
            "INSERT INTO alerts_sent(fingerprint, store, last_sent) VALUES (?,?,?) "
            "ON CONFLICT(fingerprint, store) DO UPDATE SET last_sent=excluded.last_sent",
            (fingerprint, store, datetime.now(timezone.utc).isoformat(timespec="seconds")),
        )
        self.db.commit()
