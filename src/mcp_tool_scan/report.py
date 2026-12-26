"""Run the checks over a target and build the JSON report."""

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from importlib.metadata import version
from typing import Any

from mcp_tool_scan.checks import code, metadata
from mcp_tool_scan.findings import Finding
from mcp_tool_scan.target import Target

# A check returns None when the target has nothing for it to look at.
Check = Callable[[Target], Iterable[Finding] | None]
CHECKS: dict[str, Check] = {
    metadata.NAME: metadata.check_metadata,
    code.NAME: code.check_code,
}
FIELDS = ("check", "severity", "tool", "message", "evidence")  # of a finding in the report
FLAGGING = {"medium", "high"}  # low findings are notes, such as honest text in another script
SCANNER = "mcp-tool-scan"


@dataclass(frozen=True)
class Scan:
    """What the checks found. `checks_run` says what was looked at, so that `flagged: false` with
    nothing run cannot be read as a clean result.
    """

    target: Target
    checks_run: list[str]
    findings: list[Finding]

    @property
    def flagged(self) -> bool:
        """Say whether there is at least one medium or high finding."""
        return any(finding.severity in FLAGGING for finding in self.findings)


def run_checks(target: Target, checks: Mapping[str, Check] = CHECKS) -> Scan:
    """Run every check. An error in any of them propagates: there is no partial result."""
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
    return Scan(target, run, findings)


def finding_fields(finding: Finding) -> dict[str, Any]:
    return {name: getattr(finding, name) for name in FIELDS}


def json_report(scan: Scan) -> dict[str, Any]:
    return {
        "scanner": SCANNER,
        "scanner_version": version(SCANNER),
        "checks_run": scan.checks_run,
        "skipped": list(scan.target.skipped),
        "flagged": scan.flagged,
        "findings": [finding_fields(finding) for finding in scan.findings],
    }


def build_report(target: Target, checks: Mapping[str, Check] = CHECKS) -> dict[str, Any]:
    """Run every check and return the JSON report."""
    return json_report(run_checks(target, checks))
