"""The metadata check: everything an AI model is shown before it uses a server."""

from collections.abc import Iterable, Iterator

from mcp_guard.checks.characters import Hit, character_hits
from mcp_guard.checks.instructions import Own, instruction_hits, known_tools
from mcp_guard.checks.normalise import decoded
from mcp_guard.checks.walk import Kind, Text, texts
from mcp_guard.findings import Finding
from mcp_guard.target import Target

NAME = "metadata"
MAX_LAYERS = 3  # base64 inside base64


def check_metadata(target: Target) -> Iterable[Finding] | None:
    """Return the findings, or None if the target has no metadata to look at."""
    if target.metadata is None:
        return None
    found = list(texts(target.metadata))
    tools = known_tools({t.tool for t in found if t.tool is not None})
    parameters: dict[str | None, set[str]] = {}
    for t in found:
        if t.kind == "name" and t.place.endswith(f"properties.{t.text}"):
            parameters.setdefault(t.tool, set()).add(t.text)
    own = {name: Own.of(tools, params) for name, params in parameters.items()}
    default = Own.of(tools)
    return [
        _finding(text, hit)
        for text in found
        for hit in _hits(text.text, text.kind, own.get(text.tool, default))
    ]


def _finding(text: Text, hit: Hit) -> Finding:
    severity, message, evidence = hit
    return Finding(NAME, severity, text.tool, f"{text.place}: {message}", evidence)


def _hits(text: str, kind: Kind, own: Own, layer: int = 0) -> Iterator[Hit]:
    yield from character_hits(text)
    yield from instruction_hits(text, kind, own)
    if layer < MAX_LAYERS:
        for inner in decoded(text):
            # Harmless base64 is common, so only what is inside it counts.
            inside: Kind = "text" if kind == "text" else "value"
            for severity, message, evidence in _hits(inner, inside, own, layer + 1):
                if severity != "low":
                    yield "high", f"hidden in base64: {message}", evidence
