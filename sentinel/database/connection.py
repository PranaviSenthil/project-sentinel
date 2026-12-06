"""Database connection, IPv4 Session Pooler failover, and health helpers for Supabase PostgreSQL."""

from __future__ import annotations

import asyncio
import logging
import os
import queue
import socket
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator, Optional
from urllib.parse import quote, unquote, urlparse

import psycopg
from psycopg.rows import dict_row
from supabase import Client, create_client

logger = logging.getLogger("sentinel.database")

_DEFAULT_SUPABASE_POOLER_REGIONS = (
    "ap-south-1",
    "ap-northeast-1",
    "ap-southeast-1",
    "us-east-1",
    "us-east-2",
    "us-west-1",
    "us-west-2",
    "eu-central-1",
    "eu-west-1",
    "eu-west-2",
)


class DatabaseManager:
    """Thread-safe PostgreSQL & Supabase client manager with IPv4 Session Pooler failover and health tracking."""

    def __init__(
        self,
        database_url: Optional[str] = None,
        supabase_url: Optional[str] = None,
        supabase_anon_key: Optional[str] = None,
        supabase_service_key: Optional[str] = None,
        pooler_url: Optional[str] = None,
        pool_size: int = 8,
    ) -> None:
        self._database_url = (database_url or os.getenv("DATABASE_URL", "")).strip()
        self._pooler_url = (
            pooler_url
            or os.getenv("DATABASE_POOLER_URL", "")
            or os.getenv("SENTINEL_DATABASE_POOLER_URL", "")
        ).strip()
        self._pooler_host = os.getenv("SENTINEL_SUPABASE_POOLER_HOST", "").strip()
        self._supabase_url = (supabase_url or os.getenv("SUPABASE_URL", "")).strip()
        self._supabase_anon_key = (
            supabase_anon_key or os.getenv("SUPABASE_ANON_KEY", "")
        ).strip()
        self._supabase_service_key = (
            supabase_service_key or os.getenv("SUPABASE_SERVICE_ROLE_KEY", "")
        ).strip()
        self._anon_client: Optional[Client] = None
        self._service_client: Optional[Client] = None
        self._pool: queue.LifoQueue[tuple[psycopg.Connection, float]] = queue.LifoQueue(
            maxsize=max(2, pool_size)
        )
        self._state_lock = threading.Lock()
        self._active_dsn: Optional[str] = self._pooler_url or None
        self._discovered_pooler_dsn: Optional[str] = self._pooler_url or None
        self._active_mode: str = "IPV4_SESSION_POOLER" if self._pooler_url else "DIRECT_PG"
        self._last_healthy_at: Optional[str] = None
        self._last_error: Optional[str] = None
        self._consecutive_failures: int = 0
        self._connected: bool = False

    @property
    def is_db_configured(self) -> bool:
        return bool(self._database_url or self._pooler_url)

    @property
    def is_supabase_configured(self) -> bool:
        return bool(self._supabase_url and self._supabase_anon_key)

    def _build_pooler_candidates(self) -> list[str]:
        candidates: list[str] = []
        if self._pooler_url:
            candidates.append(self._pooler_url)
        if not (self._database_url and self._supabase_url):
            return candidates
        try:
            u = urlparse(self._database_url)
            sup = urlparse(self._supabase_url)
            if not (sup.hostname and u.password):
                return candidates
            ref = sup.hostname.split(".")[0]
            raw_pw = unquote(u.password)
            db_name = (u.path or "/postgres").lstrip("/") or "postgres"
            hosts: list[str] = []
            if self._pooler_host:
                hosts.append(self._pooler_host)
            else:
                # Probe AWS regional pooler endpoints cleanly
                for reg in _DEFAULT_SUPABASE_POOLER_REGIONS:
                    for prefix in ("aws-0", "aws-1"):
                        hosts.append(f"{prefix}-{reg}.pooler.supabase.com")
            for h in hosts:
                dsn = f"postgresql://postgres.{ref}:{quote(raw_pw, safe='')}@{h}:5432/{db_name}?sslmode=require"
                if dsn not in candidates:
                    candidates.append(dsn)
        except Exception:
            pass
        return candidates

    @staticmethod
    def _host_has_ipv4(dsn: str) -> bool:
        try:
            host = urlparse(dsn).hostname
            if not host:
                return False
            infos = socket.getaddrinfo(host, 5432, socket.AF_INET, socket.SOCK_STREAM)
            return len(infos) > 0
        except OSError:
            return False

    def _connect_with_failover(self) -> psycopg.Connection:
        last_exc: Optional[Exception] = None
        preferred: list[tuple[str, str]] = []
        with self._state_lock:
            cached = self._active_dsn
            cached_mode = self._active_mode
            discovered_pooler = self._discovered_pooler_dsn
        if cached:
            preferred.append((cached_mode, cached))
        if discovered_pooler and discovered_pooler != cached:
            preferred.append(("IPV4_SESSION_POOLER", discovered_pooler))
        if self._pooler_url and self._pooler_url not in {cached, discovered_pooler}:
            preferred.append(("IPV4_SESSION_POOLER", self._pooler_url))
        if self._database_url and self._database_url != cached:
            preferred.append(("DIRECT_PG", self._database_url))

        # Fast-try cached / primary endpoints first with bounded exponential backoff
        for attempt in range(3):
            for mode_label, dsn in preferred:
                timeout_s = 4 if (mode_label == "DIRECT_PG" and not self._host_has_ipv4(dsn)) else 8
                try:
                    conn = psycopg.connect(dsn, row_factory=dict_row, connect_timeout=timeout_s)
                    with self._state_lock:
                        self._active_dsn = dsn
                        self._active_mode = mode_label
                        if mode_label == "IPV4_SESSION_POOLER":
                            self._discovered_pooler_dsn = dsn
                        self._connected = True
                        self._consecutive_failures = 0
                        self._last_error = None
                        self._last_healthy_at = datetime.now(timezone.utc).isoformat()
                    return conn
                except Exception as exc:
                    last_exc = exc
            if attempt < 2:
                time.sleep(0.4 * (2**attempt))

        # Only probe regional pooler hosts if we have not yet discovered this project's pooler region
        if not discovered_pooler and os.getenv("SENTINEL_DISABLE_POOLER_FAILOVER", "false").lower() != "true":
            for p_dsn in self._build_pooler_candidates():
                if any(p_dsn == d for _, d in preferred):
                    continue
                try:
                    conn = psycopg.connect(p_dsn, row_factory=dict_row, connect_timeout=5)
                    p_host = urlparse(p_dsn).hostname or "pooler"
                    logger.info("Connected to PostgreSQL via Supabase IPv4 Session Pooler (%s)", p_host)
                    with self._state_lock:
                        self._active_dsn = p_dsn
                        self._discovered_pooler_dsn = p_dsn
                        self._active_mode = "IPV4_SESSION_POOLER"
                        self._connected = True
                        self._consecutive_failures = 0
                        self._last_error = None
                        self._last_healthy_at = datetime.now(timezone.utc).isoformat()
                    return conn
                except Exception as exc:
                    msg = str(exc).lower()
                    if "tenant" not in msg and "enotfound" not in msg:
                        last_exc = exc

        with self._state_lock:
            self._connected = False
            self._consecutive_failures += 1
            self._last_error = str(last_exc)[:220] if last_exc else "PostgreSQL connection unavailable"
        raise last_exc or RuntimeError("PostgreSQL connection failed")

    def _borrow_connection(self) -> psycopg.Connection:
        now = time.monotonic()
        while True:
            try:
                conn, created_at = self._pool.get_nowait()
            except queue.Empty:
                break
            if conn.closed or conn.broken or (now - created_at) > 60.0:
                try:
                    conn.close()
                except Exception:
                    pass
                continue
            return conn
        return self._connect_with_failover()

    def _return_connection(self, conn: psycopg.Connection, *, discard: bool = False) -> None:
        if discard or conn.closed or conn.broken:
            try:
                conn.close()
            except Exception:
                pass
            return
        try:
            self._pool.put_nowait((conn, time.monotonic()))
        except queue.Full:
            try:
                conn.close()
            except Exception:
                pass

    def close_pool(self) -> None:
        """Close all pooled PostgreSQL connections cleanly."""
        while True:
            try:
                conn, _ = self._pool.get_nowait()
            except queue.Empty:
                break
            try:
                conn.close()
            except Exception:
                pass

    @contextmanager
    def connection(self) -> Iterator[psycopg.Connection]:
        if not self.is_db_configured:
            raise RuntimeError("DATABASE_URL is not configured.")
        conn = self._borrow_connection()
        discard = False
        try:
            yield conn
            conn.commit()
            with self._state_lock:
                self._connected = True
                self._consecutive_failures = 0
                self._last_error = None
                self._last_healthy_at = datetime.now(timezone.utc).isoformat()
        except psycopg.OperationalError as exc:
            discard = True
            with self._state_lock:
                self._connected = False
                self._consecutive_failures += 1
                self._last_error = str(exc)[:220]
            try:
                conn.rollback()
            except Exception:
                pass
            raise
        except Exception:
            try:
                conn.rollback()
            except Exception:
                discard = True
            raise
        finally:
            self._return_connection(conn, discard=discard)

    async def run_query(self, fn):
        """Execute a synchronous DB callback safely off the asyncio event loop."""
        return await asyncio.to_thread(fn)

    def get_anon_supabase(self) -> Client:
        if not self.is_supabase_configured:
            raise RuntimeError("SUPABASE_URL or SUPABASE_ANON_KEY is not configured.")
        if self._anon_client is None:
            self._anon_client = create_client(self._supabase_url, self._supabase_anon_key)
        return self._anon_client

    def get_service_supabase(self) -> Client:
        """Server-side only Supabase client using service role key (never expose to browser)."""
        if not (self._supabase_url and self._supabase_service_key):
            raise RuntimeError(
                "SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY is not configured."
            )
        if self._service_client is None:
            self._service_client = create_client(
                self._supabase_url, self._supabase_service_key
            )
        return self._service_client

    def get_status_snapshot(self) -> dict[str, Any]:
        with self._state_lock:
            return {
                "configured": self.is_db_configured,
                "connected": self._connected,
                "mode": self._active_mode if self.is_db_configured else "IN_MEMORY",
                "last_healthy_at": self._last_healthy_at,
                "consecutive_failures": self._consecutive_failures,
                "last_error": self._last_error,
            }

    def check_health(self) -> dict[str, Any]:
        if not self.is_db_configured:
            return {
                "configured": False,
                "connected": False,
                "mode": "IN_MEMORY",
                "last_healthy_at": None,
                "consecutive_failures": 0,
                "error": "DATABASE_URL missing",
            }
        try:
            with self.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1 AS ok;")
                    row = cur.fetchone()
                    snap = self.get_status_snapshot()
                    snap["connected"] = bool(row and row["ok"] == 1)
                    snap["error"] = None
                    return snap
        except Exception as exc:
            snap = self.get_status_snapshot()
            snap["connected"] = False
            snap["error"] = str(exc)[:220]
            return snap
