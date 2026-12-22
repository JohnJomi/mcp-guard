"""Run the checks over a target and build the JSON report."""

from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict
from importlib.metadata import version
from typing import Any

from mcp_guard.findings import Finding
from mcp_guard.target import Target

Check = Callable[[Target], Iterable[Finding]]
CHECKS: dict[str, Check] = {}  # filled by the checks as they are added


def build_report(target: Target, checks: Mapping[str, Check] = CHECKS) -> dict[str, Any]:
    """Run every check. An error in any of them propagates: there is no partial report.

    `checks_run` says what was looked at, so that `flagged: false` with nothing run cannot be
    read as a clean result.
    """
    findings: list[Finding] = []
    for name, check in checks.items():
        for finding in check(target):
            if not isinstance(finding, Finding):
                raise TypeError(f"check {name} returned something that is not a Finding")
            findings.append(finding)
    return {
        "scanner": "mcp-guard",
        "scanner_version": version("mcp-guard"),
        "checks_run": list(checks),
        "skipped": list(target.skipped),
        "flagged": bool(findings),
        "findings": [asdict(finding) for finding in findings],
    }
