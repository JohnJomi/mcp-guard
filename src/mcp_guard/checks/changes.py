"""The change check: tools that are not what they were when the user pinned them.

A pins file holds SHA-256 hashes of each tool's description, input schema and all other fields.
They are taken over JSON with sorted keys and otherwise exact text, so an invisible character is a
change, and so is 1 against 1.0, true or "1", or a missing field against null. The order of tools
and of keys is not a change; the order inside a list is.

A finding says that something changed, not that it is an attack: honest updates are reported too.
Limits:
- only tools are pinned: changes to prompts, resources, server instructions or code are not seen;
- the first version is trusted as it is, and whoever can edit the pins file can hide a change;
- only hashes are kept, so the old text cannot be shown, nor where in a long text the change is;
- a second, identical copy of a pinned tool is not reported;
- a tool that is gone is only a low note, so a server that lost all its tools is not flagged;
- values are compared as Python reads them: the last of two equal keys, and numbers with a fraction
  or an exponent as floats.
"""

import hashlib
import json
import re
from collections.abc import Callable, Iterable
from dataclasses import replace
from pathlib import Path
from typing import Any

from mcp_guard.findings import Finding
from mcp_guard.target import MAX_BYTES, Target, TargetError, read_json

NAME = "changes"
VERSION = 1
MAX_FINDINGS = 200  # with the closing note
MAX_TEXT = 200  # characters of a tool name, and of each part of the evidence
PARTS = ("description", "input schema", "other fields")
_FIELDS = {"description": "description", "inputSchema": "input schema"}
_HASH = re.compile("[0-9a-f]{64}")

Pins = dict[str, dict[str, str]]  # tool name -> part -> hash


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _parts(tool: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Split a tool into the pinned parts. Any field without a part of its own is in the last."""
    parts: dict[str, dict[str, Any]] = {part: {} for part in PARTS}
    for key, value in tool.items():
        if key != "name":
            parts[_FIELDS.get(key, "other fields")][key] = value
    return parts


def _hashes(tool: dict[str, Any]) -> dict[str, str]:
    return {
        part: hashlib.sha256(_canonical(fields).encode()).hexdigest()
        for part, fields in _parts(tool).items()
    }


def _tools(target: Target) -> list[dict[str, Any]]:
    if target.metadata is None:
        raise TargetError("there is no snapshot, so there are no tools to pin or compare")
    tools: list[dict[str, Any]] = target.metadata["tools"]
    return tools


def pins_text(target: Target) -> str:
    """Return the pins file for a server, or raise if its tools cannot be told apart by name."""
    pins: Pins = {}
    for number, tool in enumerate(_tools(target)):
        name = tool.get("name")
        if not isinstance(name, str):
            raise TargetError(f"tools[{number}] has no text name, so it cannot be pinned")
        if name in pins:
            raise TargetError(f"two tools are called {name[:MAX_TEXT]!a}, so they cannot be pinned")
        pins[name] = _hashes(tool)
    text = json.dumps({"version": VERSION, "tools": pins}, indent=2, sort_keys=True) + "\n"
    if len(text) > MAX_BYTES:  # load_pins would refuse it
        raise TargetError(f"too many tools: the pins would be larger than {MAX_BYTES} bytes")
    return text


def load_pins(path: Path) -> Pins:
    """Read a pins file. Anything but what `pins_text` writes is an error."""
    data = read_json(path)
    if not isinstance(data, dict) or data.keys() != {"version", "tools"}:
        raise TargetError(f"{path}: not a pins file")
    if type(data["version"]) is not int or data["version"] != VERSION:
        raise TargetError(f"{path}: the version of a pins file must be {VERSION}")
    pins = data["tools"]
    if not isinstance(pins, dict) or not all(map(_is_pin, pins.values())):
        raise TargetError(f"{path}: every pinned tool needs a SHA-256 hash for {', '.join(PARTS)}")
    return pins


def _is_pin(pin: object) -> bool:
    return (
        isinstance(pin, dict)
        and pin.keys() == set(PARTS)
        and all(isinstance(h, str) and _HASH.fullmatch(h) for h in pin.values())
    )


def changes_since(pins: Pins) -> Callable[[Target], list[Finding]]:
    """Return a check that compares a server's tools with the pins."""

    def check(target: Target) -> list[Finding]:
        altered: dict[str, Finding] = {}  # the first of each name
        repeated: list[Finding] = []
        added: list[Finding] = []
        seen: set[str] = set()
        for tool in _tools(target):  # every one, so that a second tool of a name is compared too
            name = tool.get("name")
            if not isinstance(name, str):
                message = "a tool without a text name was not there when the server was pinned"
                added.append(Finding(NAME, "medium", None, message, _canonical(tool)[:MAX_TEXT]))
                continue
            seen.add(name)
            shown = f"the tool {name[:MAX_TEXT]!a}"
            if name not in pins:
                message = f"{shown} was not there when the server was pinned"
                added.append(Finding(NAME, "medium", name, message, _evidence(tool, PARTS)))
                continue
            hashes = _hashes(tool)
            changed = [part for part in PARTS if hashes[part] != pins[name][part]]
            if changed:
                message = f"{shown} has changed since it was pinned: {', '.join(changed)}"
                finding = Finding(NAME, "medium", name, message, _evidence(tool, changed))
                if altered.setdefault(name, finding) is not finding:
                    repeated.append(finding)
        # Pinned tools come first, so that new tools or more tools of one name cannot push them out.
        found = [*altered.values(), *added, *repeated]
        for name in sorted(pins.keys() - seen):
            message = f"the tool {name[:MAX_TEXT]!a} was pinned and is no longer there"
            found.append(Finding(NAME, "low", name, message, ""))
        if len(found) > MAX_FINDINGS:
            left = len(found) - MAX_FINDINGS + 1
            note = Finding(NAME, "low", None, f"{left} more changes are not listed", "")
            found = [*found[: MAX_FINDINGS - 1], note]
        return [replace(finding, file=target.snapshot) for finding in found]

    return check


def _evidence(tool: dict[str, Any], changed: Iterable[str]) -> str:
    """Return the start of each changed part as it is now."""
    parts = _parts(tool)
    lines = []
    for part in changed:
        value = parts[part]
        text = value.get("description") if part == "description" else None
        shown = text if isinstance(text, str) else _canonical(value) if value else "(none)"
        lines.append(f"{part}: {shown[:MAX_TEXT]}")
    return "\n".join(lines)
