"""Turn the result of the checks into a SARIF 2.1.0 log, the format other tools read.

The rules followed here are in the specification (its section numbers are in the comments):
https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os-complete.html

Names and texts come from the scanned server, so an attacker chooses them. They cannot become a
link or a placeholder in a message, or a URI that leaves the scanned folder. The exact text of a
finding is in the `properties` of its result, except that half of a surrogate pair is written out
as \\ud800, because strict JSON readers refuse the whole file for one.

Limits:
- a finding in a snapshot has no line; its message says which field it is in;
- a file that cannot be parsed has no line; its message has the one Python gives;
- findings that are equal in the JSON report are one result here, at the first place they are in;
- the note that there are too many findings in the code has no location.
"""

import os
from importlib.metadata import version
from typing import Any
from urllib.parse import quote

from mcp_guard.checks import changes, code, metadata
from mcp_guard.findings import Finding, Severity
from mcp_guard.report import SCANNER, Scan, finding_fields

SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)
LEVELS: dict[Severity, str] = {"high": "error", "medium": "warning", "low": "note"}
# One rule for each check, listed whether it ran or not: `checks_run` says which did.
RULES = {
    metadata.NAME: "Suspicious text in what an AI model is shown about the server.",
    code.NAME: "A risky pattern in the Python source, or a file that could not be checked.",
    changes.NAME: "A tool is not what it was when the server was pinned.",
}
MAX_NAME = 200  # characters of a tool name in a location; the properties have all of it
ROOT = "%SRCROOT%"  # stands for the scanned folder, whose real path is private


def sarif_log(scan: Scan) -> dict[str, Any]:
    folder, skipped = scan.target.source_folder, scan.target.skipped
    notes = []
    if skipped:
        text = f"Folders that were not read: {len(skipped)}. The properties of this run list them."
        notes.append({"level": "warning", "message": {"text": text}})
    if not_run := [name for name in RULES if name not in scan.checks_run]:
        text = f"Checks that did not run: {', '.join(not_run)}."
        notes.append({"level": "note", "message": {"text": text}})
    invocation = {"executionSuccessful": True, "toolExecutionNotifications": notes}
    ids = dict.fromkeys([*RULES, *(finding.check for finding in scan.findings)])
    rules = [
        {"id": name, "shortDescription": {"text": RULES[name]}} if name in RULES else {"id": name}
        for name in ids
    ]
    about_root = "The scanned folder, or the folder that the scanned snapshot file is in."
    run = {
        "tool": {"driver": {"name": SCANNER, "version": version(SCANNER), "rules": rules}},
        "invocations": [invocation],
        "originalUriBaseIds": {ROOT: {"description": {"text": about_root}}},  # 3.14.14
        "newlineSequences": ["\r\n", "\n", "\r"],  # what Python counts as the end of a line
        "columnKind": "unicodeCodePoints",  # required (3.14.27), although no columns are given
        "results": [_result(finding) for finding in scan.findings],
        "properties": {
            "checks_run": scan.checks_run,
            "skipped": [folder + name for name in skipped],
            "flagged": scan.flagged,
        },
    }
    log: dict[str, Any] = _readable({"$schema": SCHEMA, "version": "2.1.0", "runs": [run]})
    return log


def _result(finding: Finding) -> dict[str, Any]:
    location: dict[str, Any] = {}
    if finding.file is not None:
        artifact = {"uri": _uri(finding.file), "uriBaseId": ROOT}
        location["physicalLocation"] = {"artifactLocation": artifact}
        if finding.line is not None:
            location["physicalLocation"]["region"] = {"startLine": finding.line}
    if finding.tool is not None:
        location["logicalLocations"] = [{"name": finding.tool[:MAX_NAME], "kind": "tool"}]
    return {
        "ruleId": finding.check,
        "level": LEVELS[finding.severity],
        "message": {"text": _plain(finding.message)},
        "locations": [location] if location else [],
        "properties": finding_fields(finding),
    }


def _plain(text: str) -> str:
    """Return a message without placeholders (3.11.5) and embedded links (3.11.6).

    Braces are doubled, as the specification asks. It has no escape for a whole link, so a space
    goes into the `](` that every link needs.
    """
    return text.replace("{", "{{").replace("}", "}}").replace("](", "] (")


def _uri(path: str) -> str:
    """Return a path inside the scanned folder as a relative URI reference (3.10.1, 3.4.3)."""
    if not {"", ".", ".."}.isdisjoint(path.split("/")):  # "" is an absolute path or a double slash
        raise ValueError(f"not a path inside the scanned folder: {path!a}")
    return quote(os.fsencode(path), safe="/")  # the bytes of the name on disk, also if not UTF-8


def _readable(value: Any) -> Any:
    """Write out what is not valid Unicode, in every text of the log."""
    if isinstance(value, str):
        return value.encode("utf-8", "backslashreplace").decode()
    if isinstance(value, dict):
        return {key: _readable(item) for key, item in value.items()}
    return [_readable(item) for item in value] if isinstance(value, list) else value
