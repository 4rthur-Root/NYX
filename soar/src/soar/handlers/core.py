from __future__ import annotations

import logging
import time
import uuid

from soar.integrations import OPNsenseClient
from soar.models.alert import Alert
from soar.models.decision import Decision
from soar.models.response import OpnsenseResult, Response

logger = logging.getLogger("soar.handlers")


def _base_response(alert: Alert, decision: Decision) -> dict:
    now_ms = int(time.time() * 1000)
    return {
        "response_id": str(uuid.uuid4()),
        "alert_id": alert.alert_id,
        "alert_timestamp": alert.timestamp,
        "response_timestamp": now_ms,
        "latency_ms": now_ms - alert.timestamp,               
        "action": decision.action,
        "skip_reason": decision.skip_reason,
        "enrichment": decision.enrichment,
        
    }


def handle_block_ip(alert: Alert, decision: Decision) -> Response:
    client = OPNsenseClient()
    ip = alert.attacker_ip

    if not ip:
        return Response(
            **_base_response(alert, decision),
            status="failed",  
            error="attacker_ip is None, cannot block",
        )
        
    logger.info(
        "block_ip — scenario=%s rule=%s ip=%s target=%s",
        decision.scenario_type, alert.rule_id, ip, alert.target_host,
    )

    opnsense = client.block_ip(ip)
    status = "success" if opnsense.api_status_code == 200 else "failed"
    error = None if status == "success" else f"OPNsense: blocage de {ip} non confirmé"

    return Response(
        **_base_response(alert, decision),
        status=status,
        opnsense=opnsense,
        error=error,
    )


def handle_notify(alert: Alert, decision: Decision) -> Response:
    logger.info(
        "NOTIFY — rule=%s scenario=%s ip=%s enrichment=%s",
        alert.rule_id,
        decision.scenario_type,
        alert.attacker_ip,
        decision.enrichment,
    )

    return Response(
        **_base_response(alert, decision),
        status="success",
    )


def handle_ignore(alert: Alert, decision: Decision) -> Response:
    return Response(
        **_base_response(alert, decision),
        status="skipped",
    )
