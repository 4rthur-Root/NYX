from __future__ import annotations

import time
import logging
import sqlite3
from pathlib import Path
from typing import Optional

from soar.config.settings import settings

logger = logging.getLogger("soar.db")

_connection: Optional[sqlite3.Connection] = None
MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"


def get_connection() -> sqlite3.Connection:
    global _connection
    if _connection is None:
        db_path = settings.database_path
        db_path.parent.mkdir(parents=True, exist_ok=True)
        _connection = sqlite3.connect(str(db_path), check_same_thread=False)
        _connection.row_factory = sqlite3.Row
        _connection.execute("PRAGMA journal_mode=WAL")
        _connection.execute("PRAGMA foreign_keys=ON")
        logger.info("Connexion SQLite ouverte: %s", db_path)
    return _connection


def close_connection():
    global _connection
    if _connection is not None:
        _connection.close()
        _connection = None
        logger.info("Connexion SQLite fermée")


def _ensure_migrations_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        """CREATE TABLE IF NOT EXISTS schema_migrations (
               version TEXT PRIMARY KEY,
               applied_at INTEGER NOT NULL
           )"""
    )
    conn.commit()


def _applied_versions(conn: sqlite3.Connection) -> set[str]:
    rows = conn.execute("SELECT version FROM schema_migrations").fetchall()
    return {r["version"] for r in rows}


def _apply_migration(conn: sqlite3.Connection, path: Path) -> None:
    sql = path.read_text(encoding="utf-8")
    conn.commit()  
    conn.execute("PRAGMA foreign_keys=OFF")
    try:
        conn.executescript(sql)
        violations = conn.execute("PRAGMA foreign_key_check").fetchall()
        if violations:
            raise sqlite3.IntegrityError(
                f"foreign_key_check: {len(violations)} violation(s) après {path.name}"
            )
        conn.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
            (path.name, int(time.time())),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.execute("PRAGMA foreign_keys=ON")


def initialize_db() -> None:
    conn = get_connection()
    _ensure_migrations_table(conn)
    applied = _applied_versions(conn)

    for path in sorted(MIGRATIONS_DIR.glob("*.sql")):
        if path.name in applied:
            logger.debug("Migration déjà appliquée: %s", path.name)
            continue
        if not path.read_text(encoding="utf-8").strip():
            continue
        _apply_migration(conn, path)
        logger.info("Migration appliquée: %s", path.name)
