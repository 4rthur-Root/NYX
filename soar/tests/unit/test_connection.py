import sqlite3
import threading

import pytest

from soar.config.settings import settings
from soar.db.connection import close_connection, get_connection


@pytest.fixture(autouse=True)
def _db(tmp_path):
    original = settings._config["paths"]["database"]
    settings._config["paths"]["database"] = str(tmp_path / "test.db")
    close_connection()
    yield
    close_connection()
    settings._config["paths"]["database"] = original


def _in_thread(fn):
    box = {}

    def run():
        try:
            box["result"] = fn()
        except BaseException as e:
            box["error"] = e

    t = threading.Thread(target=run)
    t.start()
    t.join(10)
    assert not t.is_alive()
    if "error" in box:
        raise box["error"]
    return box.get("result")


def test_same_thread_gets_same_connection():
    assert get_connection() is get_connection()


def test_other_thread_gets_its_own_connection():
    main_conn = get_connection()

    other = _in_thread(get_connection)

    assert other is not main_conn


def test_uncommitted_write_is_invisible_to_other_threads():
    conn = get_connection()
    conn.execute("CREATE TABLE scratch (v INTEGER)")
    conn.commit()

    started, release = threading.Event(), threading.Event()

    def writer():
        c = get_connection()
        c.execute("INSERT INTO scratch VALUES (1)")
        started.set()
        release.wait(5)
        c.rollback()

    t = threading.Thread(target=writer)
    t.start()
    try:
        assert started.wait(5)
        count = get_connection().execute("SELECT COUNT(*) FROM scratch").fetchone()[0]
    finally:
        release.set()
        t.join(5)

    assert count == 0


def test_close_connection_closes_connections_of_all_threads():
    other = _in_thread(get_connection)

    close_connection()

    with pytest.raises(sqlite3.ProgrammingError):
        other.execute("SELECT 1")
    assert get_connection() is not other


def test_concurrent_writers_do_not_hit_database_is_locked():
    conn = get_connection()
    conn.execute("CREATE TABLE scratch (v INTEGER)")
    conn.commit()
    errors = []

    def run():
        try:
            c = get_connection()
            for i in range(20):
                c.execute("INSERT INTO scratch VALUES (?)", (i,))
                c.commit()
        except Exception as e:
            errors.append(e)

    threads = [threading.Thread(target=run) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(15)

    assert errors == []
    assert conn.execute("SELECT COUNT(*) FROM scratch").fetchone()[0] == 80