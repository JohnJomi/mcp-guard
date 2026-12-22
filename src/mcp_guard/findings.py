"""The one shape every check reports in."""

from dataclasses import dataclass
from typing import Literal, get_args

Severity = Literal["low", "medium", "high"]


@dataclass(frozen=True)
class Finding:
    check: str
    severity: Severity
    tool: str | None
    message: str
    evidence: str

    def __post_init__(self) -> None:
        if self.severity not in get_args(Severity):
            raise ValueError(f"severity must be low, medium or high, not {self.severity!r}")
        if self.tool is not None and not isinstance(self.tool, str):
            raise ValueError("tool must be text or null")
        for field in ("check", "message", "evidence"):
            if not isinstance(getattr(self, field), str):
                raise ValueError(f"{field} must be text")
