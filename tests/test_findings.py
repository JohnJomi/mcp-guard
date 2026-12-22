from dataclasses import FrozenInstanceError
from typing import Any

import pytest

from mcp_guard.findings import Finding

GOOD: dict[str, Any] = {
    "check": "metadata",
    "severity": "high",
    "tool": "add",
    "message": "m",
    "evidence": "e",
}


@pytest.mark.parametrize("severity", ["low", "medium", "high"])
def test_every_severity_and_a_serverwide_finding_are_accepted(severity: str) -> None:
    data: dict[str, Any] = {**GOOD, "severity": severity, "tool": None}
    assert Finding(**data).tool is None


@pytest.mark.parametrize(
    "change",
    [
        {"severity": "critical"},
        {"severity": "HIGH"},
        {"tool": 3},
        {"check": None},
        {"message": b"m"},
        {"evidence": ["e"]},
    ],
)
def test_bad_fields_are_refused(change: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        Finding(**{**GOOD, **change})


def test_a_finding_cannot_be_changed() -> None:
    finding = Finding(**GOOD)
    with pytest.raises(FrozenInstanceError):
        finding.severity = "low"  # type: ignore[misc]
