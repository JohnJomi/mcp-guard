"""List every piece of text in a server's metadata, with where it was found."""

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, Literal

# name: a tool, prompt or parameter name. value: a default, enum, const or example.
Kind = Literal["name", "value", "text"]
VALUES = {"default", "enum", "const", "examples"}


@dataclass(frozen=True, eq=False, slots=True)
class Place:
    """One step into the metadata, a key or a list index, and the place it was taken from.

    Each place is one object, compared by identity. Its text is only made when it is shown: a
    long key is part of the place of everything below it, so keeping all texts would take far
    more memory than the snapshot itself.
    """

    parent: "Place | None"
    step: str | int

    def __str__(self) -> str:
        """Return for example "tools[0].inputSchema.properties.city.default"."""
        steps: list[str] = []
        here: Place | None = self
        while here is not None:
            steps.append(f"[{here.step}]" if isinstance(here.step, int) else f".{here.step}")
            here = here.parent
        return "".join(reversed(steps)).removeprefix(".")


@dataclass(frozen=True, slots=True)
class Text:
    tool: str | None
    place: Place
    field: Place  # of the innermost key the text is under: the place without its list indexes
    kind: Kind
    text: str


def texts(metadata: dict[str, Any]) -> Iterator[Text]:
    """Yield all non-empty strings, and all keys, since parameter names are keys.

    Nothing is left out by field name, so text in an unexpected field is still seen. A stack is
    used instead of recursion so that deep nesting cannot stop the scan.
    """
    # (value, place, field, kind, tool, whether the keys here are parameter names)
    stack: list[tuple[Any, Place, Place, Kind, str | None, bool]] = []
    names: dict[str, str] = {}  # equal names become one object, which is quick to compare
    for key, value in reversed(metadata.items()):
        top = Place(None, key)
        if key == "tools" and isinstance(value, list):
            for number, tool in reversed(list(enumerate(value))):
                name = tool.get("name") if isinstance(tool, dict) else None
                owner = names.setdefault(name, name) if isinstance(name, str) else None
                stack.append((tool, Place(top, number), top, "text", owner, False))
        else:
            stack.append((value, top, top, "text", None, False))
    while stack:
        value, place, field, kind, tool, named = stack.pop()
        if isinstance(value, str):
            if value.strip():
                yield Text(tool, place, field, kind, value)
        elif isinstance(value, list):
            for number, item in reversed(list(enumerate(value))):
                stack.append((item, Place(place, number), field, kind, tool, False))
        elif isinstance(value, dict):
            places = {key: Place(place, key) for key in value}
            for key, item in reversed(value.items()):
                inside: Kind = kind
                if not named and key in VALUES:
                    inside = "value"
                elif not named and key == "name" and kind == "text":
                    inside = "name"
                parameters = not named and key == "properties" and isinstance(item, dict)
                stack.append((item, places[key], places[key], inside, tool, parameters))
            for key in reversed(value):
                if key.strip():
                    stack.append((key, places[key], places[key], "name", tool, False))
