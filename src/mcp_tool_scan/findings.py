"""The one shape every check reports in."""

from dataclasses import dataclass, field
from typing import Literal, get_args

Severity = Literal["low", "medium", "high"]
# The scanned server chooses the texts and how many findings there are, so both have a limit.
MAX_FINDINGS = 200  # of one check, with the closing note
MAX_TEXT = 200  # characters of a name or a place; evidence can be a little longer


def cut(text: str) -> str:
    """Return a text with its middle left out if it is too long, and say so in that place.

    Two long names can look the same afterwards, so only cut what is shown, not what is compared.
    """
    left = len(text) - MAX_TEXT
    if left <= 0:
        return text
    return f"{text[: MAX_TEXT // 2]}[... {left} more characters ...]{text[-MAX_TEXT // 2 :]}"


@dataclass(frozen=True)
class Finding:
    check: str
    severity: Severity
    tool: str | None
    message: str
    evidence: str
    # Where it is: a path inside the scanned folder, and a line. The JSON report leaves these out,
    # and two findings that differ only here count as the same one.
    file: str | None = field(default=None, compare=False)
    line: int | None = field(default=None, compare=False)

    def __post_init__(self) -> None:
        if self.severity not in get_args(Severity):
            raise ValueError(f"severity must be low, medium or high, not {self.severity!r}")
        if self.tool is not None and not isinstance(self.tool, str):
            raise ValueError("tool must be text or null")
        for name in ("check", "message", "evidence"):
            if not isinstance(getattr(self, name), str):
                raise ValueError(f"{name} must be text")
