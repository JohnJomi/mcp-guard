"""The metadata check: everything an AI model is shown before it uses a server."""

from collections import Counter
from collections.abc import Callable, Iterable, Iterator

from mcp_tool_scan.checks.characters import Hit, character_hits
from mcp_tool_scan.checks.instructions import Own, instruction_hits, known_tools
from mcp_tool_scan.checks.language import language_hits
from mcp_tool_scan.checks.normalise import decoded
from mcp_tool_scan.checks.private_paths import Carriers, can_carry, private_path_hits
from mcp_tool_scan.checks.walk import Kind, Place, Text, texts
from mcp_tool_scan.findings import MAX_FINDINGS, Finding, cut
from mcp_tool_scan.target import Target

NAME = "metadata"
MAX_LAYERS = 3  # base64 inside base64


def check_metadata(target: Target) -> Iterable[Finding] | None:
    """Return the findings, or None if the target has no metadata to look at."""
    if target.metadata is None:
        return None
    found = list(texts(target.metadata))
    tools = known_tools({t.tool for t in found if t.tool is not None})
    parameters: dict[str | None, set[str]] = {}
    places: dict[Place, str] = {}
    for t in found:
        if t.kind == "name" and t.place.step == t.text and _holds_parameters(t.place.parent):
            parameters.setdefault(t.tool, set()).add(t.text)
            places[t.place] = t.text
    own = {name: Own.of(tools, params) for name, params in parameters.items()}
    default = Own.of(tools)
    carriers = _carriers(found, places)
    hits = [
        (text, hit)
        for text in found
        for hit in _hits(text.text, text.kind, own.get(text.tool, default), carriers(text))
    ]
    listed = [_finding(text, hit, target.snapshot) for text, hit in _most_important(hits)]
    if left := len(hits) - len(listed):
        note = f"{left} more findings are not listed"
        listed.append(Finding(NAME, "low", None, note, "", target.snapshot))
    return listed


def _most_important(hits: list[tuple[Text, Hit]]) -> list[tuple[Text, Hit]]:
    """Return all hits, or if there are too many, the most severe ones that leave room for a note.

    A flood about one tool should not hide the others. So within a severity, the first hit of each
    kind for a tool goes before repeats, and the tools take turns.
    """
    if len(hits) <= MAX_FINDINGS:
        return hits
    severities = ("high", "medium", "low")
    seen: Counter[tuple[str | None, ...]] = Counter()
    ranks = []
    for number, (text, (severity, message, _)) in enumerate(hits):
        kind, tool = (text.tool, severity, message), (text.tool, severity)
        ranks.append((severities.index(severity), seen[kind] > 0, seen[tool], number))
        seen.update((kind, tool))
    chosen = sorted(ranks)[: MAX_FINDINGS - 1]
    return [hits[number] for _, number in sorted((rank[0], rank[-1]) for rank in chosen)]


def _holds_parameters(place: Place | None) -> bool:
    return place is not None and str(place.step).endswith("properties")


def _carriers(found: list[Text], places: dict[Place, str]) -> Callable[[Text], Carriers]:
    """Return a lookup of the parameters that could carry a file's contents, for each text."""
    # What each field belongs to, looked up once: a long key can have thousands of texts under it.
    # No field of a schema has a dot in its name.
    fields = {t.field for t in found}
    described = {field: field.parent for field in fields if "." not in str(field.step)}
    types: dict[Place, set[str]] = {}
    fixed: set[Place] = set()
    for t in found:
        parent, field, in_list = described.get(t.field), str(t.field.step), t.place is not t.field
        if parent in places and t.kind != "name":
            if field.startswith("type"):
                types.setdefault(parent, set()).add(t.text)
            elif field == ("enum" if in_list else "const"):
                fixed.add(parent)
    able = {
        place
        for place, name in places.items()
        if can_carry(name, types.get(place, ()), place in fixed)
    }
    by_tool: dict[str | None, set[str]] = {}
    for t in found:
        if t.place in able:
            by_tool.setdefault(t.tool, set()).add(places[t.place])
    names = {tool: frozenset(group) for tool, group in by_tool.items()}
    # Text about the whole server may give orders for any of its tools.
    names[None] = frozenset().union(*names.values())

    def of(t: Text) -> Carriers:
        inside = t.kind == "text" and described.get(t.field) in able
        return Carriers(names.get(t.tool, frozenset()), t.tool, inside)

    return of


def _finding(text: Text, hit: Hit, file: str) -> Finding:
    severity, message, evidence = hit
    tool = None if text.tool is None else cut(text.tool)
    return Finding(NAME, severity, tool, f"{cut(str(text.place))}: {message}", evidence, file)


def _hits(text: str, kind: Kind, own: Own, carriers: Carriers, layer: int = 0) -> Iterator[Hit]:
    yield from character_hits(text)
    yield from instruction_hits(text, kind, own)
    if kind != "name":  # a name is a label, not a sentence
        yield from private_path_hits(text, carriers)
        yield from language_hits(text)
    if layer < MAX_LAYERS:
        for inner in decoded(text):
            # Harmless base64 is common, so only what is inside it counts.
            inside: Kind = "text" if kind == "text" else "value"
            for severity, message, evidence in _hits(inner, inside, own, carriers, layer + 1):
                if severity != "low":
                    yield "high", f"hidden in base64: {message}", evidence
