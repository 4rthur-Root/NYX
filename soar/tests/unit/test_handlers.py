import uuid
from unittest.mock import patch
from dataclasses import replace
import json
from pathlib import Path

import jsonschema

import pytest

from soar.engine import rules
from soar.handlers.handler import (
    HANDLERS,
    get_handler,
    handle_block_ip,
    handle_ignore,
    handle_notify,
)
from soar.models.alert import Alert, EventDetail
from soar.models.decision import Decision
from soar.models.response import OpnsenseResult, Response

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
    events_count=15,
    events_details=[
        EventDetail(
            timestamp=1749999940000,
            event_type="ssh_failure",
            source_host="debian-server",
            raw_log="Failed password from 1.2.3.4",
        )
    ],
)

S1_DECISION = Decision(
    alert=S1_ALERT,
    scenario_type="S1",
    action="block_ip",
)

NOTIFY_DECISION = Decision(
    alert=S1_ALERT,
    scenario_type="S3",
    action="notify",
)

IGNORE_DECISION = Decision(
    alert=S1_ALERT,
    scenario_type="S1",
    action="none",
    skip_reason="whitelisted",
)


class TestBlockIpHandler:
    def test_block_ip_success(self):
        with patch("soar.handlers.core.OPNsenseClient") as MockClient:
            client = MockClient.return_value
            client.block_ip.return_value.api_status_code = 200

            resp = handle_block_ip(S1_ALERT, S1_DECISION)

        assert resp.status == "success"
        assert resp.action == "block_ip"
        assert resp.alert_id == "a1"
        assert resp.opnsense is not None
        assert resp.error is None
        client.block_ip.assert_called_once_with("1.2.3.4")

    def test_block_ip_api_failure(self):
        with patch("soar.handlers.core.OPNsenseClient") as MockClient:
            client = MockClient.return_value
            client.block_ip.return_value.api_status_code = 500
            client.block_ip.return_value.retry_count = 3

            resp = handle_block_ip(S1_ALERT, S1_DECISION)

        assert resp.status == "failed"
        assert resp.opnsense is not None
        assert resp.opnsense.api_status_code == 500
        assert resp.error is not None

    def test_block_ip_null_ip(self):
        alert_null_ip = Alert(
            alert_id="a2",
            timestamp=1,
            rule_id="SSH_BRUTEFORCE_001",
            severity="CRITICAL",
            attacker_ip=None,
            target_host="h", target_ip="10.0.1.20",
            mitre_tactic="TA0006", mitre_technique="T1110",
            events_count=1, events_details=[],
        )
        dec = Decision(alert=alert_null_ip, scenario_type="S1", action="block_ip")

        resp = handle_block_ip(alert_null_ip, dec)

        assert resp.status =="failed"
        assert resp.error == "attacker_ip is None, cannot block"
        assert resp.opnsense is None


class TestNotifyHandler:
    def test_notify_returns_success(self):
        resp = handle_notify(S1_ALERT, NOTIFY_DECISION)

        assert resp.status == "success"
        assert resp.action == "notify"

    def test_notify_includes_enrichment(self):
        from soar.models.decision import EnrichmentResult

        dec = NOTIFY_DECISION
        dec = Decision(
            alert=S1_ALERT,
            scenario_type=dec.scenario_type,
            action=dec.action,
            skip_reason=dec.skip_reason,
            enrichment=EnrichmentResult(
                source="abuseipdb", abuseipdb_score=10, fallback_used=False
            ),
        )

        resp = handle_notify(S1_ALERT, dec)

        assert resp.status == "success"
        assert resp.enrichment is not None
        assert resp.enrichment.abuseipdb_score == 10


class TestIgnoreHandler:
    def test_ignore_returns_skipped(self):
        resp = handle_ignore(S1_ALERT, IGNORE_DECISION)

        assert resp.status == "skipped"
        assert resp.action == "none"
        assert resp.opnsense is None


class TestHandlerRegistry:
    def test_handlers_maps_block_ip(self):
        assert "block_ip" in HANDLERS
        assert HANDLERS["block_ip"] is handle_block_ip

    def test_handlers_maps_notify(self):
        assert "notify" in HANDLERS
        assert HANDLERS["notify"] is handle_notify

    def test_handlers_maps_none(self):
        assert "none" in HANDLERS
        assert HANDLERS["none"] is handle_ignore

    def test_all_playbook_actions_have_handlers(self):
        for action in rules.PLAYBOOK.values():
            assert action in HANDLERS, f"Missing handler for action: {action}"

class TestGetHandlerDispatcher:

    def test_returns_ignore_for_none_action(self):
        dec = Decision(alert=S1_ALERT, scenario_type="S1", action="none")
        fn = get_handler(dec)
        assert fn is handle_ignore

    def test_returns_none_for_unknown_action(self):
        dec = Decision(alert=S1_ALERT, scenario_type="S1", action="unknown_action")
        fn = get_handler(dec)
        assert fn is None

    def test_falls_back_to_action_handler_for_unknown_scenario(self):
        dec = Decision(alert=S1_ALERT, scenario_type="UNKNOWN", action="block_ip")
        fn = get_handler(dec)
        assert fn is handle_block_ip
        
    @pytest.mark.parametrize("rule_id", sorted(rules.PLAYBOOK))
    def test_handler_matches_playbook_action(self, rule_id):
        action = rules.PLAYBOOK[rule_id]
        decision = Decision(
            alert=replace(S1_ALERT, rule_id=rule_id),
            scenario_type=rules.RULE_TO_SCENARIO[rule_id],
            action=action,
        )
        assert get_handler(decision) is HANDLERS[action]

    def test_notify_override_on_ssh_scenario_does_not_block(self):
        decision = Decision(alert=S1_ALERT, scenario_type="S1", action="notify")
        with patch("soar.handlers.core.OPNsenseClient") as opnsense:
            response = get_handler(decision)(S1_ALERT, decision)

        opnsense.assert_not_called()
        assert response.action == "notify"
        assert response.status == "success"

    def test_s3_notify_never_calls_opnsense(self):
        alert = replace(
            S1_ALERT, rule_id="MALICIOUS_FILE_EXEC_001", attacker_ip="1.2.3.4"
        )
        decision = Decision(alert=alert, scenario_type="S3", action="notify")
        with patch("soar.handlers.core.OPNsenseClient") as opnsense:
            response = get_handler(decision)(alert, decision)

        opnsense.assert_not_called()
        assert response.action == "notify"
        assert response.status == "success"
        
        
        
def test_response_id_is_a_unique_uuid():
    decision = Decision(
        alert=S1_ALERT,
        scenario_type="S1",
        action="none",
        skip_reason="whitelisted",
    )
    r1 = handle_ignore(S1_ALERT, decision)
    r2 = handle_ignore(S1_ALERT, decision)

    assert str(uuid.UUID(r1.response_id)) == r1.response_id
    assert r1.response_id != r2.response_id
    

RESPONSE_SCHEMA = json.loads(
    (Path(__file__).resolve().parents[3] / "docs" / "response-scheme.json").read_text()
)


def _assert_conforms(response):
    jsonschema.validate(
        response.to_dict(),
        RESPONSE_SCHEMA,
        format_checker=jsonschema.FormatChecker(),
    )


VALID_ALERT = replace(S1_ALERT, alert_id="11111111-1111-4111-8111-111111111111")


def test_unknown_rule_response_conforms_to_schema():
    decision = Decision(
        alert=VALID_ALERT, scenario_type="UNKNOWN",
        action="none", skip_reason="unknown_rule",
    )
    _assert_conforms(handle_ignore(VALID_ALERT, decision))


def test_notify_response_conforms_to_schema():
    decision = Decision(alert=VALID_ALERT, scenario_type="S3", action="notify")
    _assert_conforms(handle_notify(VALID_ALERT, decision))


def test_failed_response_conforms_to_schema():
    alert = replace(VALID_ALERT, attacker_ip=None)
    decision = Decision(alert=alert, scenario_type="S1", action="block_ip")
    response = handle_block_ip(alert, decision)

    assert response.status == "failed"
    _assert_conforms(response)