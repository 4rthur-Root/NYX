import pytest
import shutil
from soar.db import connection
import sqlite3

@pytest.fixture
def migrations_dir(tmp_path, monkeypatch):
    connection.close_connection()
    monkeypatch.setattr(
        type(connection.settings),
        "database_path",
        property(lambda self: tmp_path / "test.db"),
    )
    mig = tmp_path / "migrations"
    mig.mkdir()
    monkeypatch.setattr(connection, "MIGRATIONS_DIR", mig)
    yield mig
    connection.close_connection()


REAL_MIGRATIONS = connection.MIGRATIONS_DIR  # capturé avant le monkeypatch

def test_002_keeps_rows_and_foreign_key(migrations_dir):
    shutil.copy(REAL_MIGRATIONS / "001_initial_schema.sql", migrations_dir)
    connection.initialize_db()
    conn = connection.get_connection()
    conn.execute(
        "INSERT INTO alerts (alert_id, rule_id, severity, target_host, target_ip, timestamp) "
        "VALUES ('a1', 'R1', 'CRITICAL', 'h', '10.0.1.20', 1)"
    )
    conn.execute(
        "INSERT INTO responses (response_id, alert_id, action, status, "
        "alert_timestamp, response_timestamp, latency_ms) "
        "VALUES ('r1', 'a1', 'none', 'skipped', 1, 2, 1)"
    )
    conn.commit()

    shutil.copy(REAL_MIGRATIONS / "002_alerts_nullable_target_ip.sql", migrations_dir)
    connection.initialize_db()

    assert conn.execute("SELECT target_ip FROM alerts WHERE alert_id='a1'").fetchone()[0] == "10.0.1.20"
    conn.execute(
        "INSERT INTO alerts (alert_id, rule_id, severity, target_host, target_ip, timestamp) "
        "VALUES ('a2', 'R1', 'CRITICAL', 'h', NULL, 1)"
    )
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    fk = conn.execute("PRAGMA foreign_key_list(responses)").fetchall()
    assert fk[0]["table"] == "alerts"

def test_003_converts_error_status_to_failed(migrations_dir):
    for name in ("001_initial_schema.sql", "002_alerts_nullable_target_ip.sql"):
        shutil.copy(REAL_MIGRATIONS / name, migrations_dir)
    connection.initialize_db()
    conn = connection.get_connection()
    conn.execute(
        "INSERT INTO alerts (alert_id, rule_id, severity, target_host, timestamp) "
        "VALUES ('a1', 'R1', 'CRITICAL', 'h', 1)"
    )
    for rid, status in (("r-err", "error"), ("r-ok", "success")):
        conn.execute(
            "INSERT INTO responses (response_id, alert_id, action, status, "
            "alert_timestamp, response_timestamp, latency_ms) "
            "VALUES (?, 'a1', 'block_ip', ?, 1, 2, 1)",
            (rid, status),
        )
    conn.commit()

    shutil.copy(REAL_MIGRATIONS / "003_status_failed.sql", migrations_dir)
    connection.initialize_db()

    rows = conn.execute("SELECT response_id, status FROM responses").fetchall()
    assert {r["response_id"]: r["status"] for r in rows} == {
        "r-err": "failed",
        "r-ok": "success",
    }
    
def test_004_dedupes_children_then_enforces_uniqueness(migrations_dir):
    for name in (
        "001_initial_schema.sql",
        "002_alerts_nullable_target_ip.sql",
        "003_status_failed.sql",
    ):
        shutil.copy(REAL_MIGRATIONS / name, migrations_dir)
    connection.initialize_db()
    conn = connection.get_connection()
    conn.execute(
        "INSERT INTO alerts (alert_id, rule_id, severity, target_host, timestamp) "
        "VALUES ('a1', 'R1', 'CRITICAL', 'h', 1)"
    )
    conn.execute(
        "INSERT INTO responses (response_id, alert_id, action, status, "
        "alert_timestamp, response_timestamp, latency_ms) "
        "VALUES ('r1', 'a1', 'block_ip', 'success', 1, 2, 1)"
    )
    for score in (10, 90):
        conn.execute(
            "INSERT INTO enrichments (response_id, source, abuseipdb_score, fallback_used) "
            "VALUES ('r1', 'abuseipdb', ?, 0)", (score,),
        )
        conn.execute(
            "INSERT INTO opnsense_actions (response_id, rule_id, blocked_ip, "
            "api_status_code, retry_count) VALUES ('r1', 'soar_blocklist', '1.2.3.4', 200, 1)"
        )
    conn.commit()

    shutil.copy(REAL_MIGRATIONS / "004_unique_response_children.sql", migrations_dir)
    connection.initialize_db()

    scores = [r[0] for r in conn.execute(
        "SELECT abuseipdb_score FROM enrichments WHERE response_id = 'r1'")]
    assert scores == [90]
    assert conn.execute("SELECT COUNT(*) FROM opnsense_actions").fetchone()[0] == 1
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO enrichments (response_id, source, fallback_used) "
            "VALUES ('r1', 'x', 0)"
        )
        
def test_005_adds_events_details_column(migrations_dir):
    for name in (
        "001_initial_schema.sql",
        "002_alerts_nullable_target_ip.sql",
        "003_status_failed.sql",
        "004_unique_response_children.sql",
    ):
        shutil.copy(REAL_MIGRATIONS / name, migrations_dir)
    connection.initialize_db()
    conn = connection.get_connection()
    conn.execute(
        "INSERT INTO alerts (alert_id, rule_id, severity, target_host, timestamp) "
        "VALUES ('a1', 'R1', 'CRITICAL', 'h', 1)"
    )
    conn.commit()

    shutil.copy(REAL_MIGRATIONS / "005_alerts_events_details.sql", migrations_dir)
    connection.initialize_db()

    columns = [r["name"] for r in conn.execute("PRAGMA table_info(alerts)")]
    assert "events_details" in columns
    row = conn.execute("SELECT events_details FROM alerts WHERE alert_id = 'a1'").fetchone()
    assert row[0] is None