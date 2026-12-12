BEGIN;

DROP TABLE IF EXISTS alerts_new;

CREATE TABLE alerts_new (
    alert_id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    attacker_ip TEXT,
    target_host TEXT NOT NULL,
    target_ip TEXT,
    mitre_tactic TEXT,
    mitre_technique TEXT,
    events_count INTEGER NOT NULL DEFAULT 0,
    timestamp INTEGER NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
);

INSERT INTO alerts_new (
    alert_id, rule_id, severity, attacker_ip, target_host, target_ip,
    mitre_tactic, mitre_technique, events_count, timestamp, created_at
)
SELECT
    alert_id, rule_id, severity, attacker_ip, target_host, target_ip,
    mitre_tactic, mitre_technique, events_count, timestamp, created_at
FROM alerts;

DROP TABLE alerts;
ALTER TABLE alerts_new RENAME TO alerts;

CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts(created_at);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_id ON alerts(rule_id);

COMMIT;