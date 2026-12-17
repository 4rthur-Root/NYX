import dataclasses

import pytest

from soar.models.outcome import OutcomeStatus, ProcessingResult


def test_success_has_no_reason_by_default():
    r = ProcessingResult.success()
    assert r.status == OutcomeStatus.SUCCESS
    assert r.reason is None


def test_rejected_carries_reason():
    r = ProcessingResult.rejected("aucun handler")
    assert r.status == OutcomeStatus.REJECTED
    assert r.reason == "aucun handler"


def test_retry_carries_reason():
    r = ProcessingResult.retry("base indisponible")
    assert r.status == OutcomeStatus.RETRY
    assert r.reason == "base indisponible"


def test_result_is_frozen():
    r = ProcessingResult.success()
    with pytest.raises(dataclasses.FrozenInstanceError):
        r.status = OutcomeStatus.RETRY