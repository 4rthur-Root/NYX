from __future__ import annotations

import json
from pathlib import Path

import pytest
import sqlite3

from flask_app.app import create_app
from flask_app.routes.alerts import _parse_events


@pytest.fixture
def app():
    app = create_app()
    app.config["TESTING"] = True
    app.config["MOCK_MODE"] = True
    return app


@pytest.fixture
def client(app):
    return app.test_client()


class TestMetricsRoute:
    def test_metrics_page_returns_200(self, client):
        resp = client.get("/metrics")
        assert resp.status_code == 200

    def test_metrics_page_contains_charts(self, client):
        resp = client.get("/metrics")
        html = resp.data.decode("utf-8")
        assert "severityChart" in html
        assert "latencyChart" in html
        assert "timelineChart" in html


class TestAlertsRoute:
    def test_alerts_page_returns_200(self, client):
        resp = client.get("/alerts")
        assert resp.status_code == 200

    def test_alerts_page_contains_mock_alerts(self, client):
        resp = client.get("/alerts")
        html = resp.data.decode("utf-8")
        assert "SSH_BRUTEFORCE_001" in html
        assert "SMB_EXFIL_001" in html
        assert "MALICIOUS_FILE_EXEC_001" in html

    def test_alert_detail_returns_200(self, client):
        resp = client.get("/alerts/550e8400-e29b-41d4-a716-446655440001")
        assert resp.status_code == 200

    def test_alert_detail_contains_ip(self, client):
        resp = client.get("/alerts/550e8400-e29b-41d4-a716-446655440001")
        html = resp.data.decode("utf-8")
        assert "185.220.101.99" in html


class TestResponsesRoute:
    def test_responses_page_returns_200(self, client):
        resp = client.get("/responses")
        assert resp.status_code == 200

    def test_responses_page_contains_block_ip(self, client):
        resp = client.get("/responses")
        html = resp.data.decode("utf-8")
        assert "block_ip" in html


class TestHealthRoute:
    def test_health_returns_ok(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200
        data = json.loads(resp.data)
        assert data["status"] == "ok"
        
class TestParseEvents:
    def test_accepts_list_and_json_string(self):
        events = [{"event_type": "ssh_failure", "raw_log": "Failed password"}]
        assert _parse_events(events) == events
        assert _parse_events(json.dumps(events)) == events

    def test_is_tolerant(self):
        assert _parse_events(None) == []
        assert _parse_events("") == []
        assert _parse_events("pas du json") == []
        assert _parse_events('{"pas": "une liste"}') == []


class TestAlertDetailFromDatabase:
    @pytest.fixture
    def db_client(self, tmp_path):
        db = tmp_path / "soar.db"
        conn = sqlite3.connect(db)
        conn.execute(
            """CREATE TABLE alerts (
                alert_id TEXT PRIMARY KEY, rule_id TEXT, severity TEXT,
                attacker_ip TEXT, target_host TEXT, target_ip TEXT,
                mitre_tactic TEXT, mitre_technique TEXT, events_count INTEGER,
                timestamp INTEGER, created_at INTEGER, events_details TEXT)"""
        )
        events = [{
            "timestamp": 1749999940000, "event_type": "ssh_failure",
            "source_host": "debian-server", "raw_log": "Failed password from 1.2.3.4",
            "actor_user": None, "actor_role": None, "target_resource": None,
        }]
        conn.execute(
            "INSERT INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            ("alert-db-1", "SSH_BRUTEFORCE_001", "CRITICAL", "1.2.3.4", "debian-server",
             "10.0.1.20", "TA0006", "T1110", 1, 1750000000000, 1, json.dumps(events)),
        )
        conn.commit()
        conn.close()

        app = create_app()
        app.config["TESTING"] = True
        app.config["MOCK_MODE"] = False
        app.config["SOAR_DB_PATH"] = str(db)
        return app.test_client()

    def test_events_are_rendered_as_events_not_characters(self, db_client):
        resp = db_client.get("/alerts/alert-db-1")
        html = resp.data.decode("utf-8")

        assert resp.status_code == 200
        assert "Failed password from 1.2.3.4" in html
        assert html.count("timeline-item") == 1
