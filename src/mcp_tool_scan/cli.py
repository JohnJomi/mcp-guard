"""The `mcp-tool-scan` command.

`check PATH` reports on a server. `pin PATH` prints hashes of its tools, which the user saves to a
file; `check PATH --pins FILE` then also reports the tools that have changed since. The report is
JSON of our own, or with `--format sarif` a SARIF 2.1.0 log. The exit code is the same for both.

Exit codes of `check`: 0 not flagged, 1 flagged (a medium or high finding), 2 no report, because an
input could not be read or a check failed. A Python file that cannot be parsed is a medium finding,
so it exits with 1. Low findings are notes: they are in the report but do not change the exit code.
`pin` exits with 0, or with 2 if it printed no pins.
"""

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from mcp_tool_scan.checks import changes
from mcp_tool_scan.report import CHECKS, json_report, run_checks
from mcp_tool_scan.sarif import sarif_log
from mcp_tool_scan.target import load_target

CLEAN, FLAGGED, FAILED = 0, 1, 2


def _discard_stdout() -> None:
    """Stop Python flushing the closed pipe again at exit, which would change the exit code."""
    try:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    except (OSError, ValueError):
        pass  # no real file behind stdout


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-tool-scan", description="Scan an MCP server.")
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="scan a snapshot or a source folder")
    check.add_argument("path", type=Path, help="snapshot.json, or a folder; nothing in it is run")
    check.add_argument(
        "--pins", type=Path, metavar="FILE", help="also report tools changed since `pin` made FILE"
    )
    check.add_argument(
        "--format", choices=("json", "sarif"), default="json", help="of the report; default: json"
    )
    pin = commands.add_parser("pin", help="print hashes of the tools, to save as a pins file")
    pin.add_argument("path", type=Path, help="snapshot.json, or a folder that has one")
    args = parser.parse_args(argv)  # exits with 2 on bad arguments
    try:
        target = load_target(args.path)
        flagged = False
        if args.command == "pin":
            output = changes.pins_text(target)
        else:
            checks = dict(CHECKS)
            if args.pins is not None:
                checks[changes.NAME] = changes.changes_since(changes.load_pins(args.pins))
            scan = run_checks(target, checks)
            flagged = scan.flagged
            report = sarif_log(scan) if args.format == "sarif" else json_report(scan)
            # ASCII output keeps invisible and look-alike characters visible as escapes.
            output = json.dumps(report, indent=2) + "\n"
        sys.stdout.write(output)
        sys.stdout.flush()
    except Exception as exc:  # any failure must end as "could not scan", never as clean
        sys.stderr.write(f"mcp-tool-scan: error: {type(exc).__name__}: {exc}\n")
        if isinstance(exc, BrokenPipeError):
            _discard_stdout()
        return FAILED
    return FLAGGED if flagged else CLEAN


if __name__ == "__main__":
    sys.exit(main())
