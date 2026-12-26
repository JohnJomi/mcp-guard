from collections.abc import Iterable
from typing import Any

import pytest

from mcp_tool_scan.findings import Finding
from mcp_tool_scan.report import build_report
from mcp_tool_scan.target import Target

TARGET = Target({"tools": []}, skipped=(".venv",))


def found(target: Target) -> Iterable[Finding]:
    yield Finding("demo", "medium", None, "m", "a\u200bb")


def nothing(target: Target) -> Iterable[Finding]:
    return []


def test_no_checks_is_reported_as_nothing_run() -> None:
    report = build_report(TARGET, {})
    assert report["checks_run"] == [] and report["findings"] == []
    assert report["flagged"] is False and report["skipped"] == [".venv"]
    assert report["scanner"] == "mcp-tool-scan" and report["scanner_version"] == "0.0.0"


def test_findings_from_every_check_are_collected() -> None:
    report = build_report(TARGET, {"a": nothing, "b": found})
    assert report["checks_run"] == ["a", "b"] and report["flagged"] is True
    assert report["findings"] == [
        {
            "check": "demo",
            "severity": "medium",
            "tool": None,
            "message": "m",
            "evidence": "a\u200bb",
        }
    ]


def test_the_place_of_a_finding_is_not_in_the_json_report() -> None:
    def placed(target: Target) -> Iterable[Finding]:
        return [Finding("demo", "low", None, "m", "e", file="s.py", line=3)]

    [finding] = build_report(TARGET, {"a": placed})["findings"]
    assert list(finding) == ["check", "severity", "tool", "message", "evidence"]


def test_low_findings_are_reported_but_do_not_flag() -> None:
    def note(target: Target) -> Iterable[Finding]:
        return [Finding("demo", "low", None, "m", "e")]

    report = build_report(TARGET, {"a": note})
    assert len(report["findings"]) == 1 and report["flagged"] is False
    assert build_report(TARGET, {"a": note, "b": found})["flagged"] is True


def test_a_check_with_nothing_to_look_at_is_not_listed_as_run() -> None:
    assert build_report(TARGET, {"a": lambda target: None, "b": nothing})["checks_run"] == ["b"]
    assert build_report(Target(None, {"s.py": "x"}))["checks_run"] == ["code"]
    assert build_report(TARGET)["checks_run"] == ["metadata"]


def test_a_failing_check_gives_no_report() -> None:
    def broken(target: Target) -> Iterable[Finding]:
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        build_report(TARGET, {"a": found, "b": broken})


def test_a_check_returning_something_else_is_refused() -> None:
    bad: Any = lambda target: ["text"]  # noqa: E731
    with pytest.raises(TypeError, match="not a Finding"):
        build_report(TARGET, {"a": bad})
