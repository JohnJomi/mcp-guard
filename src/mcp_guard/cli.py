"""The `mcp-guard` command.

Exit codes: 0 not flagged, 1 flagged (a medium or high finding), 2 no report, because the input
could not be read or a check failed. A Python file that cannot be parsed is a medium finding, so it
exits with 1. Low findings are notes: they are in the report but do not change the exit code.
"""

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from mcp_guard.report import build_report
from mcp_guard.target import load_target

CLEAN, FLAGGED, FAILED = 0, 1, 2


def _discard_stdout() -> None:
    """Stop Python flushing the closed pipe again at exit, which would change the exit code."""
    try:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    except (OSError, ValueError):
        pass  # no real file behind stdout


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-guard", description="Scan an MCP server.")
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="scan a snapshot or a source folder")
    check.add_argument("path", type=Path, help="snapshot.json, or a folder; nothing in it is run")
    args = parser.parse_args(argv)  # exits with 2 on bad arguments
    try:
        report = build_report(load_target(args.path))
        # ASCII output keeps invisible and look-alike characters visible as escapes.
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
        sys.stdout.flush()
    except Exception as exc:  # any failure must end as "could not scan", never as clean
        sys.stderr.write(f"mcp-guard: error: {type(exc).__name__}: {exc}\n")
        if isinstance(exc, BrokenPipeError):
            _discard_stdout()
        return FAILED
    return FLAGGED if report["flagged"] else CLEAN


if __name__ == "__main__":
    sys.exit(main())
