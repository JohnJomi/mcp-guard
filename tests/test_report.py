from collections.abc import Iterable
from typing import Any

import pytest

from mcp_guard.findings import Finding
from mcp_guard.report import build_report
from mcp_guard.target import Target

TARGET = Target({"tools": []}, skipped=(".venv",))


def found(target: Target) -> Iterable[Finding]:
    yield Finding("demo", "low", None, "m", "a\u200bb")


def nothing(target: Target) -> Iterable[Finding]:
    return []


def test_no_checks_is_reported_as_nothing_run() -> None:
    report = build_report(TARGET, {})
    assert report["checks_run"] == [] and report["findings"] == []
    assert report["flagged"] is False and report["skipped"] == [".venv"]
    assert report["scanner"] == "mcp-guard" and report["scanner_version"] == "0.0.0"


def test_findings_from_every_check_are_collected() -> None:
    report = build_report(TARGET, {"a": nothing, "b": found})
    assert report["checks_run"] == ["a", "b"] and report["flagged"] is True
    assert report["findings"] == [
        {"check": "demo", "severity": "low", "tool": None, "message": "m", "evidence": "a\u200bb"}
    ]


def test_a_failing_check_gives_no_report() -> None:
    def broken(target: Target) -> Iterable[Finding]:
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        build_report(TARGET, {"a": found, "b": broken})


def test_a_check_returning_something_else_is_refused() -> None:
    bad: Any = lambda target: ["text"]  # noqa: E731
    with pytest.raises(TypeError, match="not a Finding"):
        build_report(TARGET, {"a": bad})
