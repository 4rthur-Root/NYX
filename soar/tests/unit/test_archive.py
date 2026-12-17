import os
from pathlib import Path

import pytest

from soar.watcher import archive as archive_module
from soar.watcher.archive import archive_file


def _src(tmp_path: Path, name: str = "alert.json", content: str = "x") -> Path:
    d = tmp_path / "in"
    d.mkdir(exist_ok=True)
    f = d / name
    f.write_text(content)
    return f


def test_moves_file_and_removes_source(tmp_path):
    src = _src(tmp_path)
    dest = tmp_path / "processed"

    final = archive_file(src, dest)

    assert final == dest / "alert.json"
    assert final.read_text() == "x"
    assert not src.exists()


def test_creates_destination_directory(tmp_path):
    dest = tmp_path / "deep" / "processed"
    assert not dest.exists()

    archive_file(_src(tmp_path), dest)

    assert dest.is_dir()


def test_collision_does_not_overwrite(tmp_path):
    dest = tmp_path / "processed"

    first = archive_file(_src(tmp_path, content="first"), dest)
    second = archive_file(_src(tmp_path, content="second"), dest)

    assert first.read_text() == "first"
    assert second != first
    assert second.read_text() == "second"
    assert second.suffix == ".json"


def test_many_collisions_get_distinct_names(tmp_path):
    dest = tmp_path / "processed"

    finals = {archive_file(_src(tmp_path, content=str(i)), dest) for i in range(5)}

    assert len(finals) == 5


def test_reason_file_is_named_after_final_name(tmp_path):
    dest = tmp_path / "processed"
    archive_file(_src(tmp_path, content="a"), dest)

    final = archive_file(_src(tmp_path, content="b"), dest, reason="motif invalide")

    reason = final.with_name(final.name + ".reason")
    assert reason.read_text().strip() == "motif invalide"


def test_no_reason_file_when_no_reason(tmp_path):
    final = archive_file(_src(tmp_path), tmp_path / "processed")

    assert not final.with_name(final.name + ".reason").exists()


def test_reason_is_written_before_source_is_removed(tmp_path, monkeypatch):
    src = _src(tmp_path)
    seen = {}
    real = archive_module._write_reason

    def spy(archived, reason):
        seen["source_still_there"] = src.exists()
        real(archived, reason)

    monkeypatch.setattr(archive_module, "_write_reason", spy)

    archive_file(src, tmp_path / "rejected", reason="motif")

    assert seen == {"source_still_there": True}


def test_reason_write_failure_keeps_source_and_leaves_nothing(tmp_path, monkeypatch):
    def boom(archived, reason):
        raise OSError("disk full")

    monkeypatch.setattr(archive_module, "_write_reason", boom)
    src = _src(tmp_path)
    dest = tmp_path / "rejected"

    with pytest.raises(OSError):
        archive_file(src, dest, reason="motif")

    assert src.exists()
    assert list(dest.iterdir()) == []


def test_partial_reason_file_is_cleaned_up_on_failure(tmp_path, monkeypatch):
    def partial(archived, reason):
        archived.with_name(archived.name + ".reason").write_text("partiel")
        raise OSError("disk full")

    monkeypatch.setattr(archive_module, "_write_reason", partial)
    src = _src(tmp_path)
    dest = tmp_path / "rejected"

    with pytest.raises(OSError):
        archive_file(src, dest, reason="motif")

    assert src.exists()
    assert list(dest.iterdir()) == []


def test_missing_source_raises_filenotfound(tmp_path):
    with pytest.raises(FileNotFoundError):
        archive_file(tmp_path / "absent.json", tmp_path / "processed")


def test_failed_unlink_leaves_no_copy(tmp_path, monkeypatch):
    src = _src(tmp_path)
    dest = tmp_path / "processed"
    real_unlink = os.unlink

    def fake_unlink(path, *args, **kwargs):
        if Path(path) == src:
            raise PermissionError("denied")
        return real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(archive_module.os, "unlink", fake_unlink)

    with pytest.raises(PermissionError):
        archive_file(src, dest)

    assert src.exists()
    assert list(dest.iterdir()) == []


def test_failed_unlink_also_removes_reason_file(tmp_path, monkeypatch):
    src = _src(tmp_path)
    dest = tmp_path / "rejected"
    real_unlink = os.unlink

    def fake_unlink(path, *args, **kwargs):
        if Path(path) == src:
            raise PermissionError("denied")
        return real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(archive_module.os, "unlink", fake_unlink)

    with pytest.raises(PermissionError):
        archive_file(src, dest, reason="motif")

    assert src.exists()
    assert list(dest.iterdir()) == []