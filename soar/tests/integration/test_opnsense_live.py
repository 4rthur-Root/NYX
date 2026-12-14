import os

import pytest

from soar.integrations import OPNsenseClient

pytestmark = pytest.mark.skipif(
    os.getenv("OPNSENSE_LIVE_TEST") != "1",
    reason="test contre un vrai OPNsense : définir OPNSENSE_LIVE_TEST=1",
)

TEST_IP = "203.0.113.200"
OTHER_IP = "203.0.113.201"


@pytest.fixture
def client():
    c = OPNsenseClient()
    c.unblock_ip(TEST_IP)
    c.unblock_ip(OTHER_IP)
    yield c
    c.unblock_ip(TEST_IP)
    c.unblock_ip(OTHER_IP)


def test_block_then_unblock(client):
    assert TEST_IP not in client.list_blocked()

    assert client.block_ip(TEST_IP).api_status_code == 200
    assert TEST_IP in client.list_blocked()

    assert client.unblock_ip(TEST_IP).api_status_code == 200
    assert TEST_IP not in client.list_blocked()


def test_blocking_twice_keeps_a_single_entry(client):
    assert client.block_ip(TEST_IP).api_status_code == 200
    assert client.block_ip(TEST_IP).api_status_code == 200
    assert client.list_blocked().count(TEST_IP) == 1


def test_blocking_never_erases_existing_entries(client):
    assert client.block_ip(OTHER_IP).api_status_code == 200
    assert client.block_ip(TEST_IP).api_status_code == 200

    blocked = client.list_blocked()
    assert OTHER_IP in blocked
    assert TEST_IP in blocked