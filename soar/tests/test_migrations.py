import pytest
from soar.db import connection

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