"""The metadata check: everything an AI model is shown before it uses a server."""

from collections.abc import Collection, Iterable, Iterator

from mcp_guard.checks.characters import Hit, character_hits
from mcp_guard.checks.instructions import instruction_hits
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
    tools = {t.tool for t in found if t.tool is not None}
    parameters: dict[str | None, set[str]] = {}
    for t in found:
        if t.kind == "name" and t.place.endswith(f"properties.{t.text}"):
            parameters.setdefault(t.tool, set()).add(t.text)
    return [
        _finding(text, hit)
        for text in found
        for hit in _hits(text.text, text.kind, tools, parameters.get(text.tool, set()))
    ]


def _finding(text: Text, hit: Hit) -> Finding:
    severity, message, evidence = hit
    return Finding(NAME, severity, text.tool, f"{text.place}: {message}", evidence)


def _hits(
    text: str, kind: Kind, tools: Collection[str], parameters: Collection[str], layer: int = 0
) -> Iterator[Hit]:
    yield from character_hits(text)
    yield from instruction_hits(text, kind, tools, parameters)
    if layer < MAX_LAYERS:
        for inner in decoded(text):
            # Harmless base64 is common, so only what is inside it counts.
            for severity, message, evidence in _hits(inner, "text", tools, parameters, layer + 1):
                if severity != "low":
                    yield "high", f"hidden in base64: {message}", evidence
