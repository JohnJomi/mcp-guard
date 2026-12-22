"""The `mcp-guard` command.

Exit codes: 0 no findings, 1 findings, 2 the input could not be scanned in full.
"""

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from mcp_guard.report import build_report
from mcp_guard.target import load_target

CLEAN, FLAGGED, FAILED = 0, 1, 2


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
        return FAILED
    return FLAGGED if report["flagged"] else CLEAN


if __name__ == "__main__":
    sys.exit(main())
