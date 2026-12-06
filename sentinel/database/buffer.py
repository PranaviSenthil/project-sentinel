"""Durable local SQLite telemetry buffer for zero-loss ingestion during database outages."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional


def telemetry_dedup_key(workspace_id: str, record: dict[str, Any]) -> str:
    obs = record.get("observed_at")
    obs_s = obs.isoformat() if isinstance(obs, datetime) else str(obs or "")
    raw = "|".join(
        [
            workspace_id,
            str(record.get("resource_id") or ""),
            str(record.get("metric_name") or ""),
            str(record.get("source") or ""),
            obs_s or str(record.get("evidence_id") or ""),
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class DurableTelemetryBuffer:
    """Thread-safe persistent SQLite buffer preventing silent telemetry loss during PG outages."""

    def __init__(self, db_path: Optional[str] = None) -> None:
        default_path = str(Path("data") / "sentinel_telemetry_buffer.db")
        env_path = os.getenv("SENTINEL_BUFFER_DB_PATH") or os.getenv("SENTINEL_TELEMETRY_BUFFER_PATH") or ""
        self._db_path = (db_path or env_path or default_path).strip()
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        parent = Path(self._db_path).parent
        if str(parent) and str(parent) != ".":
            parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self._db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS buffered_telemetry (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        dedup_key TEXT NOT NULL UNIQUE,
                        workspace_id TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS buffered_workflow_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        dedup_key TEXT NOT NULL UNIQUE,
                        event_kind TEXT NOT NULL,
                        workspace_id TEXT,
                        payload_json TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );
                    """
                )
                conn.commit()

    def count_pending(self) -> int:
        with self._lock:
            with self._connect() as conn:
                r1 = conn.execute("SELECT COUNT(*) AS cnt FROM buffered_telemetry;").fetchone()
                r2 = conn.execute("SELECT COUNT(*) AS cnt FROM buffered_workflow_events;").fetchone()
                return (int(r1["cnt"]) if r1 else 0) + (int(r2["cnt"]) if r2 else 0)

    def enqueue_workflow_event(
        self, event_kind: str, workspace_id: Optional[str], payload: dict[str, Any]
    ) -> int:
        now_iso = datetime.now(timezone.utc).isoformat()
        raw = f"{event_kind}|{workspace_id or ''}|{json.dumps(payload, sort_keys=True, default=str)}"
        dkey = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        with self._lock:
            with self._connect() as conn:
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO buffered_workflow_events (
                        dedup_key, event_kind, workspace_id, payload_json, created_at
                    ) VALUES (?, ?, ?, ?, ?);
                    """,
                    (dkey, event_kind, workspace_id, json.dumps(payload, default=str), now_iso),
                )
                conn.commit()
                return int(cur.rowcount or 0)

    def peek_workflow_events(self, limit: int = 100) -> list[tuple[int, str, Optional[str], dict[str, Any]]]:
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    """
                    SELECT id, event_kind, workspace_id, payload_json
                    FROM buffered_workflow_events
                    ORDER BY id ASC LIMIT ?;
                    """,
                    (max(1, min(limit, 500)),),
                ).fetchall()
        return [
            (int(r["id"]), str(r["event_kind"]), r["workspace_id"], json.loads(r["payload_json"]))
            for r in rows
        ]

    def delete_workflow_event_ids(self, row_ids: list[int]) -> int:
        if not row_ids:
            return 0
        placeholders = ",".join("?" for _ in row_ids)
        with self._lock:
            with self._connect() as conn:
                cur = conn.execute(
                    f"DELETE FROM buffered_workflow_events WHERE id IN ({placeholders});", row_ids
                )
                conn.commit()
                return int(cur.rowcount or 0)

    def enqueue_telemetry(self, workspace_id: str, records: list[dict[str, Any]]) -> int:
        if not records:
            return 0
        now_iso = datetime.now(timezone.utc).isoformat()
        added = 0
        with self._lock:
            with self._connect() as conn:
                for rec in records:
                    r_copy = dict(rec)
                    if isinstance(r_copy.get("observed_at"), datetime):
                        r_copy["observed_at"] = r_copy["observed_at"].isoformat()
                    elif r_copy.get("observed_at") is None:
                        r_copy["observed_at"] = now_iso
                    dkey = telemetry_dedup_key(workspace_id, r_copy)
                    cur = conn.execute(
                        """
                        INSERT OR IGNORE INTO buffered_telemetry (dedup_key, workspace_id, payload_json, created_at)
                        VALUES (?, ?, ?, ?);
                        """,
                        (dkey, workspace_id, json.dumps(r_copy, default=str), now_iso),
                    )
                    if cur.rowcount and cur.rowcount > 0:
                        added += 1
                # Retain bounded safety window of newest 20,000 buffered entries
                conn.execute(
                    """
                    DELETE FROM buffered_telemetry
                    WHERE id NOT IN (SELECT id FROM buffered_telemetry ORDER BY id DESC LIMIT 20000);
                    """
                )
                conn.commit()
        return added

    def peek_batch(self, limit: int = 200) -> list[tuple[int, str, dict[str, Any]]]:
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT id, workspace_id, payload_json FROM buffered_telemetry ORDER BY id ASC LIMIT ?;",
                    (max(1, min(limit, 500)),),
                ).fetchall()
        out: list[tuple[int, str, dict[str, Any]]] = []
        for r in rows:
            rec = json.loads(r["payload_json"])
            if isinstance(rec.get("observed_at"), str):
                try:
                    rec["observed_at"] = datetime.fromisoformat(rec["observed_at"].replace("Z", "+00:00"))
                except ValueError:
                    pass
            out.append((int(r["id"]), str(r["workspace_id"]), rec))
        return out

    def delete_ids(self, row_ids: list[int]) -> int:
        if not row_ids:
            return 0
        placeholders = ",".join("?" for _ in row_ids)
        with self._lock:
            with self._connect() as conn:
                cur = conn.execute(f"DELETE FROM buffered_telemetry WHERE id IN ({placeholders});", row_ids)
                conn.commit()
                return int(cur.rowcount or 0)
