from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional


class OutcomeStatus(str, Enum):
    SUCCESS = "success"
    REJECTED = "rejected"
    RETRY = "retry"


@dataclass(frozen=True)
class ProcessingResult:
    status: OutcomeStatus
    reason: Optional[str] = None

    @classmethod
    def success(cls, reason: Optional[str] = None) -> "ProcessingResult":
        return cls(OutcomeStatus.SUCCESS, reason)

    @classmethod
    def rejected(cls, reason: str) -> "ProcessingResult":
        return cls(OutcomeStatus.REJECTED, reason)

    @classmethod
    def retry(cls, reason: str) -> "ProcessingResult":
        return cls(OutcomeStatus.RETRY, reason)