import json
import os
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
        
def _make_old(path: Path, seconds: int = 60) -> None:
    old = time.time() - seconds
    os.utime(path, (old, old))


class TestArchiving:
    @staticmethod
    def _handler(parser, directory, callback=lambda a: None):
        return AlertFileHandler(parser=parser, on_alert=callback, watch_dir=directory)

    def test_success_moves_file_to_processed(self, parser, tmp_alerts):
        handler = self._handler(parser, tmp_alerts)
        f = _write_alert(tmp_alerts)

        handler._process(str(f))

        assert not f.exists()
        assert (tmp_alerts / "processed" / f.name).exists()

    def test_rejected_moves_file_with_reason(self, parser, tmp_alerts):
        handler = self._handler(
            parser, tmp_alerts, lambda a: ProcessingResult.rejected("aucun handler")
        )
        f = _write_alert(tmp_alerts)

        handler._process(str(f))

        assert not f.exists()
        assert (tmp_alerts / "rejected" / f.name).exists()
        reason = tmp_alerts / "rejected" / (f.name + ".reason")
        assert "aucun handler" in reason.read_text()

    def test_retry_keeps_file_in_place(self, parser, tmp_alerts):
        handler = self._handler(
            parser, tmp_alerts, lambda a: ProcessingResult.retry("panne")
        )
        f = _write_alert(tmp_alerts)

        handler._process(str(f))

        assert f.exists()
        assert not (tmp_alerts / "processed").exists()
        assert not (tmp_alerts / "rejected").exists()

    def test_callback_exception_keeps_file_in_place(self, parser, tmp_alerts):
        def boom(alert):
            raise RuntimeError("boom")

        handler = self._handler(parser, tmp_alerts, boom)
        f = _write_alert(tmp_alerts)

        handler._process(str(f))

        assert f.exists()

    def test_old_invalid_file_goes_to_rejected_with_reason(self, parser, tmp_alerts):
        bad = tmp_alerts / "bad.json"
        bad.write_text("not valid json")
        _make_old(bad)
        handler = self._handler(parser, tmp_alerts)

        handler._process(str(bad))

        assert not bad.exists()
        assert (tmp_alerts / "rejected" / "bad.json").exists()
        reason = tmp_alerts / "rejected" / "bad.json.reason"
        assert reason.read_text().strip()

    def test_recent_invalid_file_is_left_alone(self, parser, tmp_alerts):
        bad = tmp_alerts / "bad.json"
        bad.write_text("not valid json")
        handler = self._handler(parser, tmp_alerts)

        handler._process(str(bad))

        assert bad.exists()
        assert not (tmp_alerts / "rejected").exists()

    def test_old_binary_file_goes_to_rejected(self, parser, tmp_alerts):
        binary = tmp_alerts / "binary.json"
        binary.write_bytes(b"\xff\xfe\x00\x80")
        _make_old(binary)
        handler = self._handler(parser, tmp_alerts)

        handler._process(str(binary))

        assert not binary.exists()
        assert (tmp_alerts / "rejected" / "binary.json").exists()

    def test_duplicate_alert_is_archived_without_callback(self, parser, tmp_alerts):
        calls = []
        handler = self._handler(
            parser, tmp_alerts, lambda a: calls.append(a.alert_id)
        )
        first = _write_alert(tmp_alerts, "alert_first.json")
        second = _write_alert(tmp_alerts, "alert_second.json")

        handler._process(str(first))
        handler._process(str(second))

        assert len(calls) == 1
        assert not second.exists()
        assert (tmp_alerts / "processed" / "alert_second.json").exists()

    def test_failed_move_retries_only_the_move(
        self, parser, tmp_alerts, monkeypatch
    ):
        calls = []
        handler = self._handler(
            parser, tmp_alerts, lambda a: calls.append(a.alert_id)
        )
        f = _write_alert(tmp_alerts)

        def deny(src, dest_dir, reason=None):
            raise PermissionError("denied")

        monkeypatch.setattr("soar.watcher.alert_watcher.archive_file", deny)
        handler._process(str(f))

        assert f.exists()
        assert ALERT_ID in handler._seen_ids

        monkeypatch.undo()
        handler._process(str(f))

        assert len(calls) == 1
        assert not f.exists()
        assert (tmp_alerts / "processed" / f.name).exists()

    def test_events_from_processed_dir_are_ignored(self, parser, tmp_alerts):
        processed = tmp_alerts / "processed"
        processed.mkdir()
        archived = _write_alert(processed, "alert_x.json")
        calls = []
        handler = self._handler(
            parser, tmp_alerts, lambda a: calls.append(a.alert_id)
        )

        handler.on_created(FileSystemEvent(str(archived)))
        handler.on_moved(
            FileSystemMovedEvent(
                src_path=str(tmp_alerts / "alert_x.json"),
                dest_path=str(archived),
            )
        )

        assert calls == []
        assert archived.exists()

    def test_without_watch_dir_nothing_is_moved(self, parser, tmp_alerts):
        handler = AlertFileHandler(parser=parser, on_alert=lambda a: None)
        f = _write_alert(tmp_alerts)

        handler._process(str(f))

        assert f.exists()


class TestWatcherArchiving:
    def test_preload_moves_processed_file(self, parser, tmp_alerts):
        f = _write_alert(tmp_alerts)
        watcher = AlertWatcher(
            watch_dir=tmp_alerts, parser=parser, on_alert=lambda a: None
        )

        watcher._preload_existing()

        assert not f.exists()
        assert (tmp_alerts / "processed" / f.name).exists()

    def test_preload_moves_old_invalid_file_to_rejected(self, parser, tmp_alerts):
        bad = tmp_alerts / "bad.json"
        bad.write_text("not valid json")
        _make_old(bad)
        watcher = AlertWatcher(
            watch_dir=tmp_alerts, parser=parser, on_alert=lambda a: None
        )

        watcher._preload_existing()

        assert not bad.exists()
        assert (tmp_alerts / "rejected" / "bad.json").exists()

    def test_live_watcher_archives_new_alert_once(self, parser, tmp_alerts):
        calls = []
        watcher = AlertWatcher(
            watch_dir=tmp_alerts,
            parser=parser,
            on_alert=lambda a: calls.append(a.alert_id),
        )
        target = tmp_alerts / "processed" / "alert_live.json"

        watcher.start()
        try:
            tmp = tmp_alerts / "alert_live.json.tmp"
            tmp.write_text(json.dumps(S1_ALERT))
            tmp.rename(tmp_alerts / "alert_live.json")

            deadline = time.time() + 3
            while time.time() < deadline and not target.exists():
                time.sleep(0.05)
            time.sleep(0.3)
        finally:
            watcher.stop()

        assert target.exists()
        assert len(calls) == 1