import json
import time
from pathlib import Path

import pytest
from watchdog.events import FileSystemEvent, FileSystemMovedEvent

from soar.parser import AlertParser
from soar.models.outcome import ProcessingResult
from soar.watcher import AlertFileHandler, AlertWatcher


S1_ALERT = {
    "alert_id": "550e8400-e29b-41d4-a716-446655440000",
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


@pytest.fixture
def parser():
    return AlertParser()


@pytest.fixture
def tmp_alerts(tmp_path: Path) -> Path:
    d = tmp_path / "alerts"
    d.mkdir()
    return d


class TestAlertFileHandler:
    def test_processes_valid_alert(self, parser, tmp_alerts):
        received = []
        handler = AlertFileHandler(parser=parser, on_alert=received.append)

        alert_file = tmp_alerts / "alert_550e.json"
        alert_file.write_text(json.dumps(S1_ALERT))

        handler.on_created(
            FileSystemEvent(str(alert_file))
        )

        assert len(received) == 1
        assert received[0].alert_id == "550e8400-e29b-41d4-a716-446655440000"

    def test_dedup_same_alert_id(self, parser, tmp_alerts):
        received = []
        handler = AlertFileHandler(parser=parser, on_alert=received.append)

        alert_file = tmp_alerts / "alert_550e.json"
        alert_file.write_text(json.dumps(S1_ALERT))

        handler.on_created(FileSystemEvent(str(alert_file)))
        handler.on_created(FileSystemEvent(str(alert_file)))

        assert len(received) == 1

    def test_ignores_tmp_files(self, parser, tmp_alerts):
        received = []
        handler = AlertFileHandler(parser=parser, on_alert=received.append)

        tmp_file = tmp_alerts / "alert_550e.json.tmp"
        tmp_file.write_text(json.dumps(S1_ALERT))

        handler.on_created(FileSystemEvent(str(tmp_file)))

        assert len(received) == 0

    def test_invalid_json_does_not_crash(self, parser, tmp_alerts):
        received = []
        handler = AlertFileHandler(parser=parser, on_alert=received.append)

        bad_file = tmp_alerts / "bad.json"
        bad_file.write_text("not valid json")

        handler.on_created(FileSystemEvent(str(bad_file)))

        assert len(received) == 0

    def test_non_existent_file_ignored(self, parser, tmp_alerts):
        received = []
        handler = AlertFileHandler(parser=parser, on_alert=received.append)

        handler._process(str(tmp_alerts / "nonexistent.json"))

        assert len(received) == 0

    def test_on_moved_triggers_processing(self, parser, tmp_alerts):
        received = []
        handler = AlertFileHandler(parser=parser, on_alert=received.append)

        src = tmp_alerts / "temp.tmp"
        dst = tmp_alerts / "alert_final.json"
        src.write_text(json.dumps(S1_ALERT))
        src.rename(dst)

        event = FileSystemMovedEvent(src_path=str(src), dest_path=str(dst))
        handler.on_moved(event)

        assert len(received) == 1


class TestAlertWatcher:
    def test_preloads_existing_alerts(self, parser, tmp_alerts):
        (tmp_alerts / "alert_001.json").write_text(json.dumps(S1_ALERT))

        received = []
        watcher = AlertWatcher(
            watch_dir=tmp_alerts,
            parser=parser,
            on_alert=received.append,
        )
        watcher._preload_existing()

        assert len(watcher._seen_ids) == 1
        assert "550e8400-e29b-41d4-a716-446655440000" in watcher._seen_ids
        assert len(received) == 1

    def test_start_stop_does_not_crash(self, parser, tmp_alerts):
        watcher = AlertWatcher(
            watch_dir=tmp_alerts,
            parser=parser,
            on_alert=lambda a: None,
        )
        watcher.start()
        time.sleep(0.2)
        watcher.stop()

ALERT_ID = S1_ALERT["alert_id"]


def _write_alert(directory: Path, name: str = "alert_550e.json") -> Path:
    f = directory / name
    f.write_text(json.dumps(S1_ALERT))
    return f


class TestCallbackContract:
    def test_none_result_counts_as_success(self, parser, tmp_alerts):
        handler = AlertFileHandler(parser=parser, on_alert=lambda a: None)

        handler._process(str(_write_alert(tmp_alerts)))

        assert ALERT_ID in handler._seen_ids

    def test_success_result_marks_alert_as_seen(self, parser, tmp_alerts):
        handler = AlertFileHandler(
            parser=parser, on_alert=lambda a: ProcessingResult.success()
        )

        handler._process(str(_write_alert(tmp_alerts)))

        assert ALERT_ID in handler._seen_ids

    def test_retry_result_allows_reprocessing(self, parser, tmp_alerts):
        results = [ProcessingResult.retry("panne"), ProcessingResult.success()]
        calls = []

        def callback(alert):
            calls.append(alert.alert_id)
            return results[len(calls) - 1]

        handler = AlertFileHandler(parser=parser, on_alert=callback)
        f = _write_alert(tmp_alerts)

        handler._process(str(f))
        assert ALERT_ID not in handler._seen_ids

        handler._process(str(f))
        assert len(calls) == 2
        assert ALERT_ID in handler._seen_ids

    def test_rejected_result_is_not_marked_as_seen(self, parser, tmp_alerts):
        handler = AlertFileHandler(
            parser=parser, on_alert=lambda a: ProcessingResult.rejected("motif")
        )

        handler._process(str(_write_alert(tmp_alerts)))

        assert ALERT_ID not in handler._seen_ids

    def test_callback_exception_allows_reprocessing(self, parser, tmp_alerts):
        calls = []

        def callback(alert):
            calls.append(alert.alert_id)
            if len(calls) == 1:
                raise RuntimeError("boom")
            return None

        handler = AlertFileHandler(parser=parser, on_alert=callback)
        f = _write_alert(tmp_alerts)

        handler._process(str(f))
        assert ALERT_ID not in handler._seen_ids

        handler._process(str(f))
        assert len(calls) == 2
        assert ALERT_ID in handler._seen_ids

    def test_unreadable_file_does_not_call_callback(
        self, parser, tmp_alerts, monkeypatch
    ):
        def deny(path):
            raise PermissionError("denied")

        monkeypatch.setattr(parser, "parse_file", deny)
        received = []
        handler = AlertFileHandler(parser=parser, on_alert=received.append)

        handler._process(str(_write_alert(tmp_alerts)))

        assert received == []
        assert ALERT_ID not in handler._seen_ids

    def test_binary_file_does_not_crash(self, parser, tmp_alerts):
        binary = tmp_alerts / "binary.json"
        binary.write_bytes(b"\xff\xfe\x00\x80")
        received = []
        handler = AlertFileHandler(parser=parser, on_alert=received.append)

        handler._process(str(binary))

        assert received == []


class TestPreloadContract:
    def test_preload_survives_callback_exception(self, parser, tmp_alerts):
        _write_alert(tmp_alerts)

        def boom(alert):
            raise RuntimeError("boom")

        watcher = AlertWatcher(watch_dir=tmp_alerts, parser=parser, on_alert=boom)

        watcher._preload_existing()

        assert watcher._seen_ids == set()

    def test_preload_skips_binary_file_and_processes_valid_one(
        self, parser, tmp_alerts
    ):
        (tmp_alerts / "binary.json").write_bytes(b"\xff\xfe\x00\x80")
        _write_alert(tmp_alerts)
        received = []
        watcher = AlertWatcher(
            watch_dir=tmp_alerts, parser=parser, on_alert=received.append
        )

        watcher._preload_existing()

        assert len(received) == 1