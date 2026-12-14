import pytest
import requests
import responses

from soar.integrations import OPNsenseClient
from soar.integrations.opnsense_client import OPNsenseError

BASE = "https://opnsense.test/api/firewall"
LIST_URL = f"{BASE}/alias_util/list/soar_blocklist"
ADD_URL = f"{BASE}/alias_util/add/soar_blocklist"
DEL_URL = f"{BASE}/alias_util/delete/soar_blocklist"
UUID_URL = f"{BASE}/alias/getAliasUUID/soar_blocklist"
ALIAS_UUID = "917fe436-b5b9-4e29-a488-4dd35054e18b"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("OPNSENSE_API_URL", "https://opnsense.test")
    monkeypatch.setenv("OPNSENSE_API_KEY", "test-key")
    monkeypatch.setenv("OPNSENSE_API_SECRET", "test-secret")
    return OPNsenseClient()


@pytest.fixture
def mocked():
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        yield rsps


def _alias_exists(mocked, exists=True):
    mocked.add(responses.GET, UUID_URL, json={"uuid": ALIAS_UUID} if exists else [])


def _rows(*ips):
    return {
        "total": len(ips), "rowCount": len(ips), "current": 1,
        "rows": [{"ip": ip} for ip in ips],
    }


def _calls(mocked, url):
    return [c for c in mocked.calls if c.request.url == url]


def _destructive_calls(mocked):
    return [
        c for c in mocked.calls
        if "alias/import" in c.request.url or "alias/reconfigure" in c.request.url
    ]


class TestListBlocked:
    def test_returns_ips(self, client, mocked):
        _alias_exists(mocked)
        mocked.add(responses.GET, LIST_URL, json=_rows("10.0.1.50", "10.0.1.51"))
        assert client.list_blocked() == ["10.0.1.50", "10.0.1.51"]

    def test_empty_alias_returns_empty_list(self, client, mocked):
        _alias_exists(mocked)
        mocked.add(responses.GET, LIST_URL, json=_rows())
        assert client.list_blocked() == []

    def test_missing_alias_is_an_error_not_an_empty_list(self, client, mocked):
        _alias_exists(mocked, exists=False)
        mocked.add(responses.GET, LIST_URL, json=_rows())
        with pytest.raises(OPNsenseError):
            client.list_blocked()

    def test_network_error_raises(self, client, mocked):
        mocked.add(responses.GET, UUID_URL, body=requests.ConnectionError("timeout"))
        with pytest.raises(OPNsenseError):
            client.list_blocked()

    def test_http_error_raises(self, client, mocked):
        _alias_exists(mocked)
        mocked.add(responses.GET, LIST_URL, status=500)
        with pytest.raises(OPNsenseError):
            client.list_blocked()

    def test_invalid_json_raises(self, client, mocked):
        _alias_exists(mocked)
        mocked.add(responses.GET, LIST_URL, body="pas du json", status=200)
        with pytest.raises(OPNsenseError):
            client.list_blocked()

    def test_unexpected_shape_raises(self, client, mocked):
        _alias_exists(mocked)
        mocked.add(responses.GET, LIST_URL, json={"rows": "oups"})
        with pytest.raises(OPNsenseError):
            client.list_blocked()


class TestBlockIp:
    def test_success_adds_then_verifies(self, client, mocked):
        _alias_exists(mocked)
        mocked.add(responses.POST, ADD_URL, json={"status": "done"})
        mocked.add(responses.GET, LIST_URL, json=_rows("10.0.1.50"))

        result = client.block_ip("10.0.1.50")

        assert result.api_status_code == 200
        assert result.retry_count == 1
        assert result.blocked_ip == "10.0.1.50"
        assert result.rule_id == "soar_blocklist"
        assert _destructive_calls(mocked) == []

    def test_invalid_ip_makes_no_request(self, client, mocked):
        result = client.block_ip("pas-une-ip")

        assert result.api_status_code == 0
        assert len(mocked.calls) == 0

    def test_logical_failure_is_not_retried(self, client, mocked):
        _alias_exists(mocked)
        mocked.add(
            responses.POST, ADD_URL,
            json={"status": "failed", "status_msg": "nonexistent alias soar_blocklist"},
        )

        result = client.block_ip("10.0.1.50")

        assert result.api_status_code == 0
        assert len(_calls(mocked, ADD_URL)) == 1

    def test_retries_on_network_error_then_succeeds(self, client, mocked):
        _alias_exists(mocked)
        mocked.add(responses.POST, ADD_URL, body=requests.ConnectionError("timeout"))
        mocked.add(responses.POST, ADD_URL, json={"status": "done"})
        mocked.add(responses.GET, LIST_URL, json=_rows("10.0.1.50"))

        result = client.block_ip("10.0.1.50")

        assert result.api_status_code == 200
        assert result.retry_count == 2

    def test_gives_up_after_three_network_errors(self, client, mocked):
        mocked.add(responses.GET, UUID_URL, json={"uuid": ALIAS_UUID})
        mocked.add(responses.POST, ADD_URL, body=requests.ConnectionError("timeout"))

        result = client.block_ip("10.0.1.50")

        assert result.api_status_code == 0
        assert result.retry_count == 3
        assert len(_calls(mocked, ADD_URL)) == 3

    def test_unverified_block_is_a_failure(self, client, mocked):
        _alias_exists(mocked)
        mocked.add(responses.POST, ADD_URL, json={"status": "done"})
        mocked.add(responses.GET, LIST_URL, json=_rows())

        result = client.block_ip("10.0.1.50")

        assert result.api_status_code == 0
        assert result.retry_count == 3

    def test_read_failure_after_add_never_overwrites(self, client, mocked):
        mocked.add(responses.GET, UUID_URL, json={"uuid": ALIAS_UUID})
        mocked.add(responses.POST, ADD_URL, json={"status": "done"})
        mocked.add(responses.GET, LIST_URL, body=requests.ConnectionError("timeout"))

        result = client.block_ip("10.0.1.50")

        assert result.api_status_code == 0
        assert _destructive_calls(mocked) == []


class TestUnblockIp:
    def test_success_deletes_then_verifies(self, client, mocked):
        _alias_exists(mocked)
        mocked.add(responses.GET, LIST_URL, json=_rows("10.0.1.50", "10.0.1.51"))
        mocked.add(responses.GET, LIST_URL, json=_rows("10.0.1.51"))
        mocked.add(responses.POST, DEL_URL, json={"status": "done"})

        result = client.unblock_ip("10.0.1.50")

        assert result.api_status_code == 200
        assert result.retry_count == 1
        assert len(_calls(mocked, DEL_URL)) == 1

    def test_already_absent_is_success_when_read_succeeded(self, client, mocked):
        _alias_exists(mocked)
        mocked.add(responses.GET, LIST_URL, json=_rows("10.0.1.51"))

        result = client.unblock_ip("10.0.1.50")

        assert result.api_status_code == 200
        assert _calls(mocked, DEL_URL) == []

    def test_read_failure_is_not_a_success(self, client, mocked):
        mocked.add(responses.GET, UUID_URL, body=requests.ConnectionError("timeout"))

        result = client.unblock_ip("10.0.1.50")

        assert result.api_status_code == 0
        assert result.retry_count == 3
        assert _calls(mocked, DEL_URL) == []

    def test_missing_alias_is_not_a_success(self, client, mocked):
        _alias_exists(mocked, exists=False)

        result = client.unblock_ip("10.0.1.50")

        assert result.api_status_code == 0
        assert _calls(mocked, DEL_URL) == []

    def test_ip_still_present_after_delete_is_a_failure(self, client, mocked):
        _alias_exists(mocked)
        mocked.add(responses.GET, LIST_URL, json=_rows("10.0.1.50"))
        mocked.add(responses.POST, DEL_URL, json={"status": "done"})

        result = client.unblock_ip("10.0.1.50")

        assert result.api_status_code == 0
        assert result.retry_count == 3


class TestIsAlreadyBlocked:
    def test_true_when_present(self, client, mocked):
        _alias_exists(mocked)
        mocked.add(responses.GET, LIST_URL, json=_rows("10.0.1.50"))
        assert client.is_already_blocked("10.0.1.50") is True

    def test_false_when_absent(self, client, mocked):
        _alias_exists(mocked)
        mocked.add(responses.GET, LIST_URL, json=_rows())
        assert client.is_already_blocked("10.0.1.99") is False