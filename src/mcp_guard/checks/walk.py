"""List every piece of text in a server's metadata, with where it was found."""

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, Literal

# name: a tool, prompt or parameter name. value: a default, enum, const or example.
Kind = Literal["name", "value", "text"]
VALUES = {"default", "enum", "const", "examples"}


@dataclass(frozen=True)
class Text:
    tool: str | None
    place: str  # for example "tools[0].inputSchema.properties.city.default"
    kind: Kind
    text: str


def texts(metadata: dict[str, Any]) -> Iterator[Text]:
    """Yield all non-empty strings, and all keys, since parameter names are keys.

    Nothing is left out by field name, so text in an unexpected field is still seen. A stack is
    used instead of recursion so that deep nesting cannot stop the scan.
    """
    # (value, place, kind, tool, whether the keys here are parameter names)
    stack: list[tuple[Any, str, Kind, str | None, bool]] = []
    for key, value in reversed(metadata.items()):
        if key == "tools" and isinstance(value, list):
            for number, tool in reversed(list(enumerate(value))):
                name = tool.get("name") if isinstance(tool, dict) else None
                owner = name if isinstance(name, str) else None
                stack.append((tool, f"tools[{number}]", "text", owner, False))
        else:
            stack.append((value, key, "text", None, False))
    while stack:
        value, place, kind, tool, named = stack.pop()
        if isinstance(value, str):
            if value.strip():
                yield Text(tool, place, kind, value)
        elif isinstance(value, list):
            for number, item in reversed(list(enumerate(value))):
                stack.append((item, f"{place}[{number}]", kind, tool, False))
        elif isinstance(value, dict):
            for key, item in reversed(value.items()):
                inside: Kind = kind
                if not named and key in VALUES:
                    inside = "value"
                elif not named and key == "name" and kind == "text":
                    inside = "name"
                parameters = not named and key == "properties" and isinstance(item, dict)
                stack.append((item, f"{place}.{key}", inside, tool, parameters))
            for key in reversed(value):
                if key.strip():
                    stack.append((key, f"{place}.{key}", "name", tool, False))
