"""Idempotent SQL migration runner for Supabase PostgreSQL."""

from __future__ import annotations

import logging
from pathlib import Path

from sentinel.database.connection import DatabaseManager

logger = logging.getLogger("sentinel.database.migrator")

DEFAULT_MIGRATIONS_DIR = Path(__file__).resolve().parents[2] / "migrations"


def apply_migrations(
    db: DatabaseManager,
    migrations_dir: Path = DEFAULT_MIGRATIONS_DIR,
) -> list[str]:
    """Apply all SQL migrations in lexical order and record applied filenames."""
    if not db.is_db_configured:
        raise RuntimeError("Cannot apply migrations without DATABASE_URL.")

    sql_files = sorted(migrations_dir.glob("*.sql"))
    applied: list[str] = []

    with db.connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS public.schema_migrations (
                    filename TEXT PRIMARY KEY,
                    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );
                """
            )
            cur.execute("SELECT filename FROM public.schema_migrations;")
            already_applied = {r["filename"] for r in cur.fetchall()}

            for sql_file in sql_files:
                if sql_file.name in already_applied:
                    continue
                sql_text = sql_file.read_text(encoding="utf-8")
                cur.execute(sql_text)
                cur.execute(
                    "INSERT INTO public.schema_migrations (filename) VALUES (%s);",
                    (sql_file.name,),
                )
                applied.append(sql_file.name)
                logger.info("Applied migration %s", sql_file.name)

    return applied
