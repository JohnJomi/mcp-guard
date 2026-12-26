# mcp-tool-scan

A security scanner for MCP servers. It looks for tool poisoning: instructions to the AI model that
are hidden in what a server says about its tools. It never runs the server that it scans. A scan
needs no network and no API key, and there are no dependencies besides Python 3.11 or newer.

**Status: before the first release.** It misses many attacks, so a server that is not flagged is not
proven safe. How it was measured, and what it misses, is in the
[results of the benchmark](https://github.com/JohnJomi/MCP-Scanner/blob/main/mcp-scanner-bench/results/v1-rc/results.md).

## What it checks
- **Tool metadata**: orders to the model, hidden or look-alike characters, encoded text, and requests
  for private files or data, in descriptions, parameters, defaults and enum values.
- **Python source code**: risky calls, by patterns inside one call. It does not follow data through
  the code. Source files in other languages are not read, and the report does not say so.
- **Changes**: which tools changed since you saved their hashes. It reports harmless changes too.

## Use
There is no package on PyPI yet. From a clone of this repository:

```
uv run --no-dev mcp-tool-scan check PATH                 # snapshot.json, or a folder with source code
uv run --no-dev mcp-tool-scan check PATH --format sarif  # for tools that read SARIF 2.1.0
uv run --no-dev mcp-tool-scan pin PATH > pins.json       # save the hashes of the tools
uv run --no-dev mcp-tool-scan check PATH --pins pins.json
```

`snapshot.json` holds what a server tells a client: its `tools` list, as in the MCP protocol. This
tool does not connect to a server to make one.

Exit codes of `check`: 0 not flagged, 1 flagged (a medium or high finding), 2 no report.

## Development
`make test lint typecheck`, with [uv](https://docs.astral.sh/uv/).

Until 25 December 2026 this code was the folder `mcp-guard/` of the benchmark's repository. The
history was kept, but the commits have other hashes than there.

## Licence
Apache-2.0, see [LICENSE](LICENSE). The SARIF schema in `tests/sarif_schema/` is not ours; its
`NOTICE.txt` has the source and the terms. To report a security problem, see [SECURITY.md](SECURITY.md).
