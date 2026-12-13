from __future__ import annotations

import logging
from typing import Callable, Optional

from soar.handlers.core import handle_block_ip, handle_ignore, handle_notify
from soar.models.alert import Alert
from soar.models.decision import Decision
from soar.models.response import Response

logger = logging.getLogger("soar.handlers")

HandlerFn = Callable[[Alert, Decision], Response]

HANDLERS: dict[str, HandlerFn] = {
    "block_ip": handle_block_ip,
    "notify": handle_notify,
    "none": handle_ignore,
}


def get_handler_for_action(action: str) -> Optional[HandlerFn]:
    return HANDLERS.get(action)


def get_handler(decision: Decision) -> Optional[HandlerFn]:
    return get_handler_for_action(decision.action)