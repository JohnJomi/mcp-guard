"""Run the checks over a target and build the JSON report."""

from collections.abc import Callable, Iterable, Mapping
from importlib.metadata import version
from typing import Any

from mcp_guard.checks import code, metadata
from mcp_guard.findings import Finding
from mcp_guard.target import Target

# A check returns None when the target has nothing for it to look at.
Check = Callable[[Target], Iterable[Finding] | None]
CHECKS: dict[str, Check] = {
    metadata.NAME: metadata.check_metadata,
    code.NAME: code.check_code,
}
FIELDS = ("check", "severity", "tool", "message", "evidence")  # of a finding in the report
FLAGGING = {"medium", "high"}  # low findings are notes, such as honest text in another script


def build_report(target: Target, checks: Mapping[str, Check] = CHECKS) -> dict[str, Any]:
    """Run every check. An error in any of them propagates: there is no partial report.

    `checks_run` says what was looked at, so that `flagged: false` with nothing run cannot be
    read as a clean result. `flagged` needs at least one medium or high finding.
    """
    findings: list[Finding] = []
    run: list[str] = []
    for name, check in checks.items():
        results = check(target)
        if results is None:
            continue
        run.append(name)
        for finding in results:
            if not isinstance(finding, Finding):
                raise TypeError(f"check {name} returned something that is not a Finding")
            findings.append(finding)
    return {
        "scanner": "mcp-guard",
        "scanner_version": version("mcp-guard"),
        "checks_run": run,
        "skipped": list(target.skipped),
        "flagged": any(finding.severity in FLAGGING for finding in findings),
        "findings": [{name: getattr(f, name) for name in FIELDS} for f in findings],
    }
