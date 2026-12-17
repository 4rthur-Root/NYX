from __future__ import annotations

import logging
import sqlite3
import threading
import time
from pathlib import Path

from soar.config.settings import settings

logger = logging.getLogger("soar.db")

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
BUSY_TIMEOUT_S = 5.0

# Une connexion par thread : SQLite gère les transactions par connexion, donc
# partager une connexion entre threads mélange leurs transactions.
_local = threading.local()
_registry_lock = threading.Lock()
_registry: list[sqlite3.Connection] = []
_generation = 0


def _open_connection() -> sqlite3.Connection:
    db_path = settings.database_path
    db_path.parent.mkdir(parents=True, exist_ok=True)
    # check_same_thread=False uniquement pour que close_connection() puisse
    # fermer depuis un thread les connexions ouvertes par les autres ;
    # chaque thread n'utilise que la sienne.
    conn = sqlite3.connect(
        str(db_path), check_same_thread=False, timeout=BUSY_TIMEOUT_S
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    logger.info(
        "Connexion SQLite ouverte: %s (thread %s)",
        db_path,
        threading.current_thread().name,
    )
    return conn


def get_connection() -> sqlite3.Connection:
    conn = getattr(_local, "connection", None)
    if conn is not None and _local.generation == _generation:
        return conn

    new_conn = _open_connection()
    with _registry_lock:
        _registry.append(new_conn)
        _local.generation = _generation
    _local.connection = new_conn
    return new_conn


def close_connection():
    """Ferme les connexions de tous les threads ; chacun en rouvrira une."""
    global _generation
    with _registry_lock:
        conns = list(_registry)
        _registry.clear()
        _generation += 1
    for conn in conns:
        try:
            conn.close()
        except sqlite3.Error:
            logger.exception("Erreur à la fermeture d'une connexion SQLite")
    _local.connection = None
    if conns:
        logger.info("Connexions SQLite fermées (%d)", len(conns))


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