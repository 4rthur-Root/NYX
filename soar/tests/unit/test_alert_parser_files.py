import json

import pytest

from soar.models.alert import Alert
from soar.parser import AlertParser, AlertValidationError

VALID_ALERT = {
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


def test_valid_file_is_parsed(parser, tmp_path):
    f = tmp_path / "alert.json"
    f.write_text(json.dumps(VALID_ALERT), encoding="utf-8")

    alert = parser.parse_file(f)

    assert isinstance(alert, Alert)
    assert alert.alert_id == VALID_ALERT["alert_id"]


def test_invalid_json_raises_validation_error(parser, tmp_path):
    f = tmp_path / "bad.json"
    f.write_text("not valid json", encoding="utf-8")

    with pytest.raises(AlertValidationError):
        parser.parse_file(f)


def test_non_utf8_content_raises_validation_error(parser, tmp_path):
    f = tmp_path / "binary.json"
    f.write_bytes(b"\xff\xfe\x00\x80\x81")

    with pytest.raises(AlertValidationError):
        parser.parse_file(f)


def test_missing_file_raises_oserror(parser, tmp_path):
    with pytest.raises(OSError):
        parser.parse_file(tmp_path / "absent.json")


def test_directory_raises_oserror(parser, tmp_path):
    with pytest.raises(OSError):
        parser.parse_file(tmp_path)