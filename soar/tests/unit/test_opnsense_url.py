import pytest

from soar.integrations.opnsense_client import OPNsenseClient


@pytest.mark.parametrize(
    "raw",
    [
        "https://10.0.1.1",
        "https://10.0.1.1/",
        "https://10.0.1.1/api",
        "https://10.0.1.1/api/",
    ],
)
def test_base_url_is_normalized(monkeypatch, raw):
    monkeypatch.setenv("OPNSENSE_API_URL", raw)
    assert OPNsenseClient()._base_url == "https://10.0.1.1"