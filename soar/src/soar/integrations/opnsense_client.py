from __future__ import annotations

import ipaddress
import logging
from typing import Callable

import requests
from requests.auth import HTTPBasicAuth

from soar.config.settings import settings
from soar.models.response import OpnsenseResult

logger = logging.getLogger("soar.integrations.opnsense")

ALIAS_NAME = "soar_blocklist"
MAX_RETRIES = 3
REQUEST_TIMEOUT_S = 5


class OPNsenseError(Exception):
    """Communication impossible ou réponse inattendue : l'état de l'alias est inconnu."""


class OPNsenseRejected(OPNsenseError):
    """OPNsense a répondu mais refuse l'opération : inutile de réessayer."""


class OPNsenseClient:
    def __init__(self):
        base = settings.opnsense_api_url.rstrip("/")
        if base.endswith("/api"):
            base = base[: -len("/api")]
        self._base_url = base
        self._auth = HTTPBasicAuth(
            settings.opnsense_api_key,
            settings.opnsense_api_secret,
        )
        self._verify = settings.opnsense_verify_ssl

    def _request(self, method: str, path: str, **kwargs):
        url = f"{self._base_url}/api/firewall/{path}"
        try:
            resp = requests.request(
                method, url,
                auth=self._auth, verify=self._verify,
                timeout=REQUEST_TIMEOUT_S, **kwargs,
            )
        except requests.RequestException as e:
            raise OPNsenseError(f"{method} {path}: {e}") from e
        if resp.status_code != 200:
            raise OPNsenseError(f"{method} {path}: HTTP {resp.status_code}")
        try:
            return resp.json()
        except ValueError as e:
            raise OPNsenseError(f"{method} {path}: réponse non JSON") from e

    def _alias_exists(self) -> bool:
        data = self._request("GET", f"alias/getAliasUUID/{ALIAS_NAME}")
        return isinstance(data, dict) and bool(data.get("uuid"))

    def list_blocked(self) -> list[str]:
        if not self._alias_exists():
            raise OPNsenseError(f"alias {ALIAS_NAME} introuvable")
        data = self._request("GET", f"alias_util/list/{ALIAS_NAME}")
        if not isinstance(data, dict) or not isinstance(data.get("rows"), list):
            raise OPNsenseError("réponse inattendue de alias_util/list")
        return [
            row["ip"] for row in data["rows"]
            if isinstance(row, dict) and "ip" in row
        ]

    def _alias_write(self, action: str, ip: str) -> None:
        data = self._request(
            "POST", f"alias_util/{action}/{ALIAS_NAME}", json={"address": ip},
        )
        status = data.get("status") if isinstance(data, dict) else None
        if status != "done":
            raise OPNsenseRejected(f"{action} {ip} refusé: {data}")

    def _run(
        self, ip: str, label: str, operation: Callable[[], None],
    ) -> OpnsenseResult:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            logger.error("%s %s: adresse IP invalide", label, ip)
            return OpnsenseResult(blocked_ip=ip, api_status_code=0, retry_count=0)

        for attempt in range(1, MAX_RETRIES + 1):
            try:
                operation()
                return OpnsenseResult(
                    rule_id=ALIAS_NAME, blocked_ip=ip,
                    api_status_code=200, retry_count=attempt,
                )
            except OPNsenseRejected as e:
                logger.error("%s %s: %s", label, ip, e)
                return OpnsenseResult(
                    blocked_ip=ip, api_status_code=0, retry_count=attempt,
                )
            except OPNsenseError as e:
                logger.warning(
                    "%s %s tentative %d/%d: %s", label, ip, attempt, MAX_RETRIES, e,
                )
        return OpnsenseResult(
            blocked_ip=ip, api_status_code=0, retry_count=MAX_RETRIES,
        )

    def block_ip(self, ip: str) -> OpnsenseResult:
        def operation() -> None:
            self._alias_write("add", ip)
            if ip not in self.list_blocked():
                raise OPNsenseError("IP absente de l'alias après ajout")

        return self._run(ip, "Blocage", operation)

    def unblock_ip(self, ip: str) -> OpnsenseResult:
        def operation() -> None:
            if ip not in self.list_blocked():
                return  # lecture réussie et IP absente : déjà débloquée
            self._alias_write("delete", ip)
            if ip in self.list_blocked():
                raise OPNsenseError("IP encore présente après suppression")

        return self._run(ip, "Déblocage", operation)

    def is_already_blocked(self, ip: str) -> bool:
        return ip in self.list_blocked()