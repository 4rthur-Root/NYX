import json
import shutil
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from soar.config.settings import settings
from soar.db.connection import close_connection, initialize_db
from soar.engine import DecisionEngine
from soar.logging.audit_logger import AuditLogger
from soar.models.decision import Decision
from soar.models.response import Response
from soar.orchestrator import AlertOrchestrator
from soar.parser import AlertParser
from soar.repositories import AlertRepository, ResponseRepository

ALERT_ID = "550e8400-e29b-41d4-a716-446655440000"
ALERT_JSON = {
    "alert_id": ALERT_ID,
    "timestamp": 1750000000000,
    "rule_id": "SSH_BRUTEFORCE_001",
    "severity": "CRITICAL",
    "attacker_ip": "10.0.1.50",
    "target_host": "debian-server",
    "target_ip": "10.0.1.20",
    "mitre_tactic": "TA0006",
    "mitre_technique": "T1110",
    "events": {
        "count": 15,
        "details": [
            {
                "timestamp": 1749999940000,
                "event_type": "ssh_failure",
                "source_host": "debian-server",
                "raw_log": "Failed password for root from 10.0.1.50 port 22",
            }
        ],
    },
    "yara_match": None,
}
GET_HANDLER = "soar.orchestrator.orchestrator.get_handler"


@pytest.fixture(autouse=True)
def _isolated_storage(tmp_path, monkeypatch):
    original = settings._config["paths"]["database"]
    settings._config["paths"]["database"] = str(tmp_path / "test.db")
    close_connection()
    initialize_db()
    monkeypatch.setattr(AuditLogger, "_write_jsonl", lambda self, record: None)
    yield
    close_connection()
    settings._config["paths"]["database"] = original


@pytest.fixture
def alerts_dir(tmp_path) -> Path:
    d = tmp_path / "alerts"
    d.mkdir()
    return d


def _drop_alert(directory: Path, name: str = "alert_550e.json") -> Path:
    f = directory / name
    f.write_text(json.dumps(ALERT_JSON))
    return f


def _response() -> Response:
    return Response(
        response_id="resp-550e",
        alert_id=ALERT_ID,
        alert_timestamp=1,
        response_timestamp=2,
        latency_ms=1,
        action="block_ip",
        status="success",
    )


def _engine(action: str = "block_ip"):
    engine = MagicMock(spec=DecisionEngine)
    engine.decide.return_value = Decision(
        alert=AlertParser().parse_dict(ALERT_JSON),
        scenario_type="S1",
        action=action,
    )
    return engine


def _run_once(engine, directory: Path) -> None:
    orch = AlertOrchestrator(
        parser=AlertParser(), decision_engine=engine, watch_dir=directory
    )
    orch.start()
    orch.stop()


def _responses():
    return ResponseRepository().list_recent(limit=50)


def test_valid_alert_is_processed_and_archived(alerts_dir):
    handler = MagicMock(return_value=_response())
    f = _drop_alert(alerts_dir)

    with patch(GET_HANDLER, return_value=handler):
        _run_once(_engine(), alerts_dir)

    handler.assert_called_once()
    assert not f.exists()
    assert (alerts_dir / "processed" / f.name).exists()
    assert [r.alert_id for r in _responses()] == [ALERT_ID]


def test_restart_on_same_folder_does_not_replay(alerts_dir):
    handler = MagicMock(return_value=_response())
    with patch(GET_HANDLER, return_value=handler):
        first = _drop_alert(alerts_dir)
        _run_once(_engine(), alerts_dir)
        assert handler.call_count == 1
        archived = alerts_dir / "processed" / first.name
        assert archived.exists()

        # Même alerte redéposée, SOAR redémarré (nouvel orchestrateur).
        shutil.copy(archived, alerts_dir / first.name)
        second_engine = _engine()
        _run_once(second_engine, alerts_dir)

    assert handler.call_count == 1
    second_engine.decide.assert_not_called()
    assert len(_responses()) == 1
    assert not (alerts_dir / first.name).exists()
    assert len(list((alerts_dir / "processed").glob("*.json"))) == 2


def test_alert_that_already_has_a_response_is_not_replayed(alerts_dir):
    AlertRepository().save(AlertParser().parse_dict(ALERT_JSON))
    ResponseRepository().save(_response())
    handler = MagicMock(return_value=_response())
    engine = _engine()
    f = _drop_alert(alerts_dir)

    with patch(GET_HANDLER, return_value=handler):
        _run_once(engine, alerts_dir)

    handler.assert_not_called()
    engine.decide.assert_not_called()
    assert (alerts_dir / "processed" / f.name).exists()
    assert len(_responses()) == 1


def test_missing_handler_moves_file_to_rejected_with_reason(alerts_dir):
    f = _drop_alert(alerts_dir)

    with patch(GET_HANDLER, return_value=None):
        _run_once(_engine("unknown_action"), alerts_dir)

    rejected = alerts_dir / "rejected"
    assert not f.exists()
    assert (rejected / f.name).exists()
    assert "unknown_action" in (rejected / (f.name + ".reason")).read_text()
    assert _responses() == []


def test_decision_exception_keeps_file_for_retry(alerts_dir):
    engine = MagicMock(spec=DecisionEngine)
    engine.decide.side_effect = ValueError("boom")
    f = _drop_alert(alerts_dir)

    _run_once(engine, alerts_dir)

    assert f.exists()
    assert not (alerts_dir / "processed").exists()
    assert not (alerts_dir / "rejected").exists()
    assert _responses() == []
