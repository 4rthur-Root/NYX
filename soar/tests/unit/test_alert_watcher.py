import json
import os
import threading
from soar.watcher.archive import archive_file as real_archive_file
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
        
def _make_old(path: Path, seconds: int = 600) -> None:
    old = time.time() - seconds
    os.utime(path, (old, old))

class TestArchiving:
    @staticmethod
    def _handler(parser, directory, callback=lambda a: None, **kwargs):
        return AlertFileHandler(
            parser=parser, on_alert=callback, watch_dir=directory, **kwargs
        )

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
            parser,
            tmp_alerts,
            lambda a: calls.append(a.alert_id),
            retry_delay_s=0,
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
        
class FakeClock:
    def __init__(self, start: float = 1000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _state_handler(parser, directory, callback, clock, **kwargs):
    options = dict(
        retry_delay_s=10,
        max_attempts=3,
        max_move_attempts=3,
        invalid_grace_s=60,
        clock=clock,
    )
    options.update(kwargs)
    return AlertFileHandler(
        parser=parser, on_alert=callback, watch_dir=directory, **options
    )


def _failing_archive(monkeypatch, failures: int) -> list:
    attempts: list = []

    def fake(src, dest_dir, reason=None):
        attempts.append(src)
        if len(attempts) <= failures:
            raise PermissionError("denied")
        return real_archive_file(src, dest_dir, reason)

    monkeypatch.setattr("soar.watcher.alert_watcher.archive_file", fake)
    return attempts


def _retry_forever(calls):
    def callback(alert):
        calls.append(alert.alert_id)
        return ProcessingResult.retry("panne")

    return callback


class TestRetryState:
    def test_event_during_delay_does_not_retry(self, parser, tmp_alerts):
        clock, calls = FakeClock(), []
        handler = _state_handler(parser, tmp_alerts, _retry_forever(calls), clock)
        f = _write_alert(tmp_alerts)

        handler._process(str(f))
        handler._process(str(f))
        assert len(calls) == 1

        clock.advance(10)
        handler._process(str(f))
        assert len(calls) == 2

    def test_rescan_retries_after_delay(self, parser, tmp_alerts):
        clock, calls = FakeClock(), []
        handler = _state_handler(parser, tmp_alerts, _retry_forever(calls), clock)
        _write_alert(tmp_alerts)

        handler.rescan_once()
        handler.rescan_once()
        assert len(calls) == 1

        clock.advance(10)
        handler.rescan_once()
        assert len(calls) == 2

    def test_success_after_retry_archives_and_clears_state(self, parser, tmp_alerts):
        clock = FakeClock()
        results = iter([ProcessingResult.retry("panne"), ProcessingResult.success()])
        handler = _state_handler(parser, tmp_alerts, lambda a: next(results), clock)
        f = _write_alert(tmp_alerts)

        handler._process(str(f))
        assert f.exists()

        clock.advance(10)
        handler._process(str(f))

        assert not f.exists()
        assert (tmp_alerts / "processed" / f.name).exists()
        assert handler._states == {}

    def test_max_attempts_moves_file_to_rejected_with_reason(self, parser, tmp_alerts):
        clock, calls = FakeClock(), []
        handler = _state_handler(parser, tmp_alerts, _retry_forever(calls), clock)
        f = _write_alert(tmp_alerts)

        for _ in range(3):
            handler._process(str(f))
            clock.advance(10)

        assert len(calls) == 3
        assert not f.exists()
        assert (tmp_alerts / "rejected" / f.name).exists()
        text = (tmp_alerts / "rejected" / (f.name + ".reason")).read_text()
        assert "nombre maximal de tentatives atteint" in text
        assert "panne" in text
        assert handler._states == {}

    def test_recent_invalid_file_does_not_count_attempts(self, parser, tmp_alerts):
        clock = FakeClock()
        handler = _state_handler(parser, tmp_alerts, lambda a: None, clock)
        bad = tmp_alerts / "bad.json"
        bad.write_text("not valid json")

        for _ in range(5):
            handler._process(str(bad))
            clock.advance(10)

        assert bad.exists()
        assert handler._states == {}

        _make_old(bad)
        handler._process(str(bad))

        assert not bad.exists()
        assert (tmp_alerts / "rejected" / "bad.json").exists()

    def test_state_dropped_when_file_disappears(self, parser, tmp_alerts):
        clock, calls = FakeClock(), []
        handler = _state_handler(parser, tmp_alerts, _retry_forever(calls), clock)
        f = _write_alert(tmp_alerts)

        handler._process(str(f))
        assert f.name in handler._states

        f.unlink()
        handler.rescan_once()

        assert handler._states == {}


class TestPendingMove:
    def test_failed_move_is_retried_by_rescan_without_callback(
        self, parser, tmp_alerts, monkeypatch
    ):
        clock, calls = FakeClock(), []
        handler = _state_handler(
            parser, tmp_alerts, lambda a: calls.append(a.alert_id), clock
        )
        f = _write_alert(tmp_alerts)
        _failing_archive(monkeypatch, failures=1)

        handler._process(str(f))

        assert f.exists()
        assert ALERT_ID in handler._seen_ids
        assert len(calls) == 1

        clock.advance(10)
        handler.rescan_once()

        assert not f.exists()
        assert (tmp_alerts / "processed" / f.name).exists()
        assert len(calls) == 1

    def test_failed_move_waits_for_delay(self, parser, tmp_alerts, monkeypatch):
        clock = FakeClock()
        handler = _state_handler(parser, tmp_alerts, lambda a: None, clock)
        f = _write_alert(tmp_alerts)
        attempts = _failing_archive(monkeypatch, failures=1)

        handler._process(str(f))
        handler.rescan_once()
        assert len(attempts) == 1

        clock.advance(10)
        handler.rescan_once()

        assert len(attempts) == 2
        assert (tmp_alerts / "processed" / f.name).exists()

    def test_move_attempts_are_capped_then_stuck(
        self, parser, tmp_alerts, monkeypatch, caplog
    ):
        clock, calls = FakeClock(), []
        handler = _state_handler(
            parser, tmp_alerts, lambda a: calls.append(a.alert_id), clock
        )
        f = _write_alert(tmp_alerts)
        attempts = _failing_archive(monkeypatch, failures=100)

        handler._process(str(f))
        for _ in range(5):
            clock.advance(10)
            handler.rescan_once()

        assert len(attempts) == 3
        assert f.exists()
        assert len(calls) == 1
        assert any("abandonné" in r.getMessage() for r in caplog.records)
        assert not (tmp_alerts / "rejected").exists()

    def test_rejected_move_failure_keeps_reason_for_retry(
        self, parser, tmp_alerts, monkeypatch
    ):
        clock = FakeClock()
        handler = _state_handler(
            parser,
            tmp_alerts,
            lambda a: ProcessingResult.rejected("motif précis"),
            clock,
        )
        f = _write_alert(tmp_alerts)
        _failing_archive(monkeypatch, failures=1)

        handler._process(str(f))
        assert f.exists()

        clock.advance(10)
        handler.rescan_once()

        assert not f.exists()
        text = (tmp_alerts / "rejected" / (f.name + ".reason")).read_text()
        assert "motif précis" in text


class TestRescan:
    def test_rescan_ignores_non_json_and_subdirectories(self, parser, tmp_alerts):
        calls = []
        handler = _state_handler(
            parser, tmp_alerts, lambda a: calls.append(a.alert_id), FakeClock()
        )
        (tmp_alerts / "alert_x.json.tmp").write_text(json.dumps(S1_ALERT))
        sub = tmp_alerts / "processed"
        sub.mkdir()
        _write_alert(sub, "alert_y.json")

        handler.rescan_once()

        assert calls == []

    def test_rescan_processes_existing_files(self, parser, tmp_alerts):
        calls = []
        handler = _state_handler(
            parser, tmp_alerts, lambda a: calls.append(a.alert_id), FakeClock()
        )
        other_id = "660e8400-e29b-41d4-a716-446655440000"
        _write_alert(tmp_alerts, "alert_a.json")
        (tmp_alerts / "alert_b.json").write_text(
            json.dumps(dict(S1_ALERT, alert_id=other_id))
        )

        handler.rescan_once()

        assert set(calls) == {ALERT_ID, other_id}

    def test_rescan_without_watch_dir_is_noop(self, parser, tmp_alerts):
        received = []
        handler = AlertFileHandler(parser=parser, on_alert=received.append)
        _write_alert(tmp_alerts)

        handler.rescan_once()

        assert received == []

    def test_concurrent_events_are_serialized(self, parser, tmp_alerts):
        calls = []

        def slow(alert):
            calls.append(alert.alert_id)
            time.sleep(0.3)

        handler = AlertFileHandler(
            parser=parser, on_alert=slow, watch_dir=tmp_alerts
        )
        f = _write_alert(tmp_alerts)
        t1 = threading.Thread(target=handler._process, args=(str(f),))
        t2 = threading.Thread(target=handler._process, args=(str(f),))

        t1.start()
        time.sleep(0.05)
        t2.start()
        t1.join(5)
        t2.join(5)

        assert len(calls) == 1

class TestRescanThread:
    @staticmethod
    def _watcher(parser, directory, callback=lambda a: None, **kwargs):
        options = dict(rescan_interval_s=0.05, retry_delay_s=0)
        options.update(kwargs)
        return AlertWatcher(
            watch_dir=directory, parser=parser, on_alert=callback, **options
        )

    def test_rescan_thread_retries_without_any_new_event(self, parser, tmp_alerts):
        calls = []
        results = iter([ProcessingResult.retry("panne"), ProcessingResult.success()])

        def callback(alert):
            calls.append(alert.alert_id)
            return next(results)

        f = _write_alert(tmp_alerts)
        target = tmp_alerts / "processed" / f.name
        watcher = self._watcher(parser, tmp_alerts, callback)

        watcher.start()
        try:
            deadline = time.time() + 3
            while time.time() < deadline and not target.exists():
                time.sleep(0.02)
        finally:
            watcher.stop()

        assert target.exists()
        assert len(calls) == 2

    def test_stop_joins_the_rescan_thread(self, parser, tmp_alerts):
        watcher = self._watcher(parser, tmp_alerts)
        watcher.start()
        thread = watcher._rescan_thread
        assert thread is not None and thread.is_alive()

        watcher.stop()

        assert not thread.is_alive()

    def test_stop_does_not_wait_for_the_interval(self, parser, tmp_alerts):
        watcher = self._watcher(parser, tmp_alerts, rescan_interval_s=30)
        watcher.start()
        started = time.time()

        watcher.stop()

        assert time.time() - started < 3

    def test_zero_interval_disables_the_thread(self, parser, tmp_alerts):
        watcher = self._watcher(parser, tmp_alerts, rescan_interval_s=0)
        watcher.start()
        try:
            assert watcher._rescan_thread is None
        finally:
            watcher.stop()

    def test_rescan_exception_does_not_stop_the_thread(self, parser, tmp_alerts):
        watcher = self._watcher(parser, tmp_alerts)
        calls = []

        def flaky():
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("boom")

        watcher._handler.rescan_once = flaky
        watcher.start()
        try:
            deadline = time.time() + 3
            while time.time() < deadline and len(calls) < 3:
                time.sleep(0.02)
        finally:
            watcher.stop()

        assert len(calls) >= 3
