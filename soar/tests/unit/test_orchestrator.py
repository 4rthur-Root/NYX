from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from soar.config.settings import settings
from soar.db.connection import close_connection, initialize_db
from soar.engine import DecisionEngine
from soar.handlers.handler import get_handler
from soar.logging.audit_logger import AuditLogger
from soar.models.alert import Alert, EventDetail
from soar.models.decision import Decision
from soar.models.outcome import OutcomeStatus
from soar.models.response import Response
from soar.orchestrator import AlertOrchestrator
from soar.parser import AlertParser
from soar.repositories import ResponseRepository

@pytest.fixture(autouse=True)
def _isolated_storage(tmp_path, monkeypatch):
    db_path = str(tmp_path / "test.db")
    original = settings._config["paths"]["database"]
    settings._config["paths"]["database"] = db_path
    close_connection()
    initialize_db()
    monkeypatch.setattr(AuditLogger, "_write_jsonl", lambda self, record: None)
    yield
    close_connection()
    settings._config["paths"]["database"] = original

S1_ALERT = Alert(
    alert_id="a1",
    timestamp=1750000000000,
    rule_id="SSH_BRUTEFORCE_001",
    severity="CRITICAL",
    attacker_ip="1.2.3.4",
    target_host="debian-server",
    target_ip="10.0.1.20",
    mitre_tactic="TA0006",
    mitre_technique="T1110",
    events_count=1,
    events_details=[
        EventDetail(
            timestamp=1749999940000,
            event_type="ssh_failure",
            source_host="debian-server",
            raw_log="Failed password from 1.2.3.4",
        )
    ],
)


def make_decision(action: str, skip_reason: str | None = None) -> Decision:
    return Decision(
        alert=S1_ALERT,
        scenario_type="S1",
        action=action,
        skip_reason=skip_reason,
    )


class TestPipeline:
    def test_full_pipeline_with_block_ip(self):
        engine = MagicMock(spec=DecisionEngine)
        engine.decide.return_value = make_decision("block_ip")

        orch = AlertOrchestrator(
            parser=MagicMock(spec=AlertParser),
            decision_engine=engine,
            watch_dir=Path("/tmp/nyx_test"),
        )

        mock_handler = MagicMock(return_value=Response(
            response_id="resp-a1",
            alert_id="a1",
            alert_timestamp=1,
            response_timestamp=2,
            latency_ms=1,
            action="block_ip",
            status="success",
        ))

        with patch("soar.orchestrator.orchestrator.get_handler", return_value=mock_handler):
            orch._on_alert(S1_ALERT)
            assert mock_handler.called

    def test_error_in_decision_does_not_crash(self, caplog):
        engine = MagicMock(spec=DecisionEngine)
        engine.decide.side_effect = ValueError("boom")

        orch = AlertOrchestrator(
            parser=MagicMock(spec=AlertParser),
            decision_engine=engine,
            watch_dir=Path("/tmp"),
        )

        orch._on_alert(S1_ALERT)

        assert any("Erreur décision" in r.message for r in caplog.records)

    def test_error_in_handler_does_not_crash(self, caplog):
        engine = MagicMock(spec=DecisionEngine)
        engine.decide.return_value = make_decision("block_ip")

        orch = AlertOrchestrator(
            parser=MagicMock(spec=AlertParser),
            decision_engine=engine,
            watch_dir=Path("/tmp"),
        )

        mock_handler = MagicMock(side_effect=RuntimeError("handler fail"))
        with patch("soar.orchestrator.orchestrator.get_handler", return_value=mock_handler):
            orch._on_alert(S1_ALERT)
            assert any("Erreur exécution handler" in r.message for r in caplog.records)

    def test_unknown_action_logs_warning(self, caplog):
        engine = MagicMock(spec=DecisionEngine)
        engine.decide.return_value = make_decision("unknown_action")

        orch = AlertOrchestrator(
            parser=MagicMock(spec=AlertParser),
            decision_engine=engine,
            watch_dir=Path("/tmp"),
        )

        orch._on_alert(S1_ALERT)

        assert any("unknown_action" in r.message for r in caplog.records)
        
def _response(status: str = "success", error: str | None = None) -> Response:
    return Response(
        response_id="resp-a1",
        alert_id="a1",
        alert_timestamp=1,
        response_timestamp=2,
        latency_ms=1,
        action="block_ip",
        status=status,
        error=error,
    )


def _orchestrator(engine) -> AlertOrchestrator:
    return AlertOrchestrator(
        parser=MagicMock(spec=AlertParser),
        decision_engine=engine,
        watch_dir=Path("/tmp/nyx_test"),
    )



class TestIdempotence:
    def test_alert_processed_once_calls_handler_once(self):
        engine = MagicMock(spec=DecisionEngine)
        engine.decide.return_value = make_decision("block_ip")
        orch = _orchestrator(engine)
        mock_handler = MagicMock(return_value=_response("success"))

        with patch("soar.orchestrator.orchestrator.get_handler", return_value=mock_handler):
            orch._on_alert(S1_ALERT)

        assert mock_handler.call_count == 1

    def test_replayed_alert_is_not_processed_again(self):
        engine = MagicMock(spec=DecisionEngine)
        engine.decide.return_value = make_decision("block_ip")
        orch = _orchestrator(engine)
        mock_handler = MagicMock(return_value=_response("success"))

        with patch("soar.orchestrator.orchestrator.get_handler", return_value=mock_handler):
            orch._on_alert(S1_ALERT)
            orch._on_alert(S1_ALERT)

        assert mock_handler.call_count == 1
        assert engine.decide.call_count == 1

    def test_failed_response_also_blocks_replay(self):
        engine = MagicMock(spec=DecisionEngine)
        engine.decide.return_value = make_decision("block_ip")
        orch = _orchestrator(engine)
        mock_handler = MagicMock(return_value=_response("failed", error="opnsense down"))

        with patch("soar.orchestrator.orchestrator.get_handler", return_value=mock_handler):
            orch._on_alert(S1_ALERT)
            orch._on_alert(S1_ALERT)

        assert mock_handler.call_count == 1
        assert engine.decide.call_count == 1
        assert ResponseRepository().get_by_alert_id("a1").status == "failed"
        
class TestOutcome:
    def test_persisted_response_is_success(self):
        engine = MagicMock(spec=DecisionEngine)
        engine.decide.return_value = make_decision("block_ip")
        orch = _orchestrator(engine)
        handler = MagicMock(return_value=_response("success"))

        with patch("soar.orchestrator.orchestrator.get_handler", return_value=handler):
            result = orch._on_alert(S1_ALERT)

        assert result.status == OutcomeStatus.SUCCESS

    def test_already_processed_is_success(self):
        engine = MagicMock(spec=DecisionEngine)
        engine.decide.return_value = make_decision("block_ip")
        orch = _orchestrator(engine)
        handler = MagicMock(return_value=_response("success"))

        with patch("soar.orchestrator.orchestrator.get_handler", return_value=handler):
            orch._on_alert(S1_ALERT)
            result = orch._on_alert(S1_ALERT)

        assert result.status == OutcomeStatus.SUCCESS
        assert handler.call_count == 1

    def test_decision_exception_is_retry(self):
        engine = MagicMock(spec=DecisionEngine)
        engine.decide.side_effect = ValueError("boom")
        orch = _orchestrator(engine)

        result = orch._on_alert(S1_ALERT)

        assert result.status == OutcomeStatus.RETRY
        assert result.reason

    def test_missing_handler_is_rejected(self):
        engine = MagicMock(spec=DecisionEngine)
        engine.decide.return_value = make_decision("unknown_action")
        orch = _orchestrator(engine)

        with patch("soar.orchestrator.orchestrator.get_handler", return_value=None):
            result = orch._on_alert(S1_ALERT)

        assert result.status == OutcomeStatus.REJECTED
        assert "unknown_action" in result.reason

    def test_handler_exception_is_retry(self):
        engine = MagicMock(spec=DecisionEngine)
        engine.decide.return_value = make_decision("block_ip")
        orch = _orchestrator(engine)
        handler = MagicMock(side_effect=RuntimeError("handler fail"))

        with patch("soar.orchestrator.orchestrator.get_handler", return_value=handler):
            result = orch._on_alert(S1_ALERT)

        assert result.status == OutcomeStatus.RETRY

    def test_audit_failure_after_write_is_success(self):
        engine = MagicMock(spec=DecisionEngine)
        engine.decide.return_value = make_decision("block_ip")
        orch = _orchestrator(engine)
        handler = MagicMock(return_value=_response("success"))

        with patch.object(orch._audit_logger, "log", side_effect=RuntimeError("audit down")):
            with patch("soar.orchestrator.orchestrator.get_handler", return_value=handler):
                result = orch._on_alert(S1_ALERT)

        assert result.status == OutcomeStatus.SUCCESS
        assert ResponseRepository().get_by_alert_id("a1") is not None

    def test_response_write_failure_is_retry(self):
        engine = MagicMock(spec=DecisionEngine)
        engine.decide.return_value = make_decision("block_ip")
        orch = _orchestrator(engine)
        handler = MagicMock(return_value=_response("success"))

        with patch.object(orch._response_writer, "write", side_effect=RuntimeError("db down")):
            with patch("soar.orchestrator.orchestrator.get_handler", return_value=handler):
                result = orch._on_alert(S1_ALERT)

        assert result.status == OutcomeStatus.RETRY
        assert ResponseRepository().get_by_alert_id("a1") is None

    def test_alert_save_failure_is_retry_before_any_action(self):
        engine = MagicMock(spec=DecisionEngine)
        orch = _orchestrator(engine)

        with patch.object(orch._alert_repo, "save", side_effect=RuntimeError("db down")):
            result = orch._on_alert(S1_ALERT)

        assert result.status == OutcomeStatus.RETRY
        engine.decide.assert_not_called()

class TestStartStop:
    def test_start_creates_watcher(self, tmp_path):
        orch = AlertOrchestrator(
            parser=MagicMock(spec=AlertParser),
            decision_engine=MagicMock(spec=DecisionEngine),
            watch_dir=tmp_path,
        )

        orch.start()
        assert orch._watcher is not None
        orch.stop()

    def test_double_stop_does_not_crash(self, tmp_path):
        orch = AlertOrchestrator(
            parser=MagicMock(spec=AlertParser),
            decision_engine=MagicMock(spec=DecisionEngine),
            watch_dir=tmp_path,
        )

        orch.start()
        orch.stop()
        orch.stop()
