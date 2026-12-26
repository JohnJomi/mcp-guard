from dataclasses import FrozenInstanceError
from typing import Any

import pytest

from mcp_tool_scan.findings import MAX_TEXT, Finding, cut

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


def test_the_place_does_not_make_a_finding_another_one() -> None:
    here, there = Finding(**GOOD, file="a.py", line=1), Finding(**GOOD, file="b.py", line=2)
    assert here == there and len({here, there}) == 1


def test_only_a_long_text_is_cut_and_both_of_its_ends_are_shown() -> None:
    longest = "x" * MAX_TEXT
    assert cut(longest) == longest
    assert cut(f"start{longest}end") == (f"start{'x' * 95}[... 8 more characters ...]{'x' * 97}end")
