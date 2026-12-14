from __future__ import annotations

import json
import logging
import sqlite3
from dataclasses import asdict
from typing import Optional

from soar.db.connection import get_connection
from soar.models.alert import Alert, EventDetail

logger = logging.getLogger("soar.repositories.alert")


def _dump_events(events: list[EventDetail]) -> str:
    return json.dumps([asdict(e) for e in events])


def _load_events(raw: Optional[str], alert_id: str) -> list[EventDetail]:
    if not raw:
        return []
    try:
        return [EventDetail(**item) for item in json.loads(raw)]
    except (ValueError, TypeError):
        logger.warning("events_details illisible pour l'alerte %s", alert_id)
        return []


def _row_to_alert(row: sqlite3.Row) -> Alert:
    return Alert(
        alert_id=row["alert_id"],
        timestamp=row["timestamp"],
        rule_id=row["rule_id"],
        severity=row["severity"],
        attacker_ip=row["attacker_ip"],
        target_host=row["target_host"],
        target_ip=row["target_ip"],
        mitre_tactic=row["mitre_tactic"],
        mitre_technique=row["mitre_technique"],
        events_count=row["events_count"],
        events_details=_load_events(row["events_details"], row["alert_id"]),
    )


class AlertRepository:
    def save(self, alert: Alert):
        conn = get_connection()
        events_json = _dump_events(alert.events_details)
        with conn:
            conn.execute(
                """INSERT OR IGNORE INTO alerts
                   (alert_id, rule_id, severity, attacker_ip, target_host, target_ip,
                    mitre_tactic, mitre_technique, events_count, timestamp, events_details)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    alert.alert_id,
                    alert.rule_id,
                    alert.severity,
                    alert.attacker_ip,
                    alert.target_host,
                    alert.target_ip,
                    alert.mitre_tactic,
                    alert.mitre_technique,
                    alert.events_count,
                    alert.timestamp,
                    events_json,
                ),
            )
            # Complète les alertes enregistrées avant la migration 005 lors d'un rejeu.
            conn.execute(
                "UPDATE alerts SET events_details = ? "
                "WHERE alert_id = ? AND events_details IS NULL",
                (events_json, alert.alert_id),
            )

    def get_by_id(self, alert_id: str) -> Optional[Alert]:
        conn = get_connection()
        row = conn.execute(
            "SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)
        ).fetchone()
        return _row_to_alert(row) if row is not None else None

    def exists(self, alert_id: str) -> bool:
        conn = get_connection()
        row = conn.execute(
            "SELECT 1 FROM alerts WHERE alert_id = ?", (alert_id,)
        ).fetchone()
        return row is not None

    def list_recent(self, limit: int = 50) -> list[Alert]:
        conn = get_connection()
        rows = conn.execute(
            "SELECT * FROM alerts ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [_row_to_alert(r) for r in rows]