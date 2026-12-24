"""Load what is to be scanned. Files are only read: nothing is imported or started.

Anything that cannot be read in full raises `TargetError`, so that a partly read server is never
reported as clean.
"""

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MAX_BYTES = 2_000_000
SNAPSHOT = "snapshot.json"
SOURCE = "source"
SKIPPED_FOLDERS = {".git", ".venv", "__pycache__"}
LISTS = ("tools", "prompts", "resources")


class TargetError(ValueError):
    """The input cannot be scanned."""


@dataclass(frozen=True)
class Target:
    metadata: dict[str, Any] | None  # None when there is only source code
    sources: dict[str, str] = field(default_factory=dict)  # relative path -> text
    skipped: tuple[str, ...] = ()  # folders that were not read
    # Where these are inside the scanned folder, or beside a snapshot that was given as a file.
    snapshot: str = SNAPSHOT
    source_folder: str = ""  # empty, or it ends with a slash; `sources` and `skipped` are in it


def load_target(path: Path) -> Target:
    """Load a snapshot file, a snapshot folder or a folder of Python files."""
    try:
        if path.is_file():
            if path.suffix.lower() != ".json":
                raise TargetError(f"{path}: expected a .json snapshot or a folder")
            return Target(_snapshot(path), snapshot=path.name)
        if path.is_dir():
            return _folder(path)
    except OSError as exc:
        raise TargetError(f"cannot read {exc.filename or path}: {exc.strerror}") from exc
    raise TargetError(f"{path}: not found, or not a file or folder")


def _folder(path: Path) -> Target:
    snapshot, source = path / SNAPSHOT, path / SOURCE
    for entry in (snapshot, source):
        if entry.is_symlink():
            raise TargetError(f"{entry}: symbolic links are not followed")
    metadata = _snapshot(snapshot) if snapshot.exists() else None
    root = source if metadata is not None and source.is_dir() else path
    sources, skipped = _sources(root)
    if metadata is None and not sources:
        raise TargetError(f"{path}: no {SNAPSHOT} and no Python files")
    source_folder = "" if root == path else f"{SOURCE}/"
    return Target(metadata, sources, skipped, source_folder=source_folder)


def _read(path: Path) -> str:
    if not path.is_file():
        raise TargetError(f"{path}: not a regular file")
    with path.open("rb") as handle:
        data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise TargetError(f"{path}: larger than {MAX_BYTES} bytes")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise TargetError(f"{path}: not UTF-8 text") from exc


def read_json(path: Path) -> Any:
    text = _read(path)
    try:
        return json.loads(text)
    except (ValueError, RecursionError) as exc:  # ValueError also covers huge numbers
        raise TargetError(f"{path}: not valid JSON") from exc


def _snapshot(path: Path) -> dict[str, Any]:
    data = read_json(path)
    if not isinstance(data, dict):
        raise TargetError(f"{path}: a snapshot is a JSON object")
    if "tools" not in data:
        raise TargetError(f"{path}: a snapshot needs a tools list")
    for name in LISTS:
        items = data.setdefault(name, [])
        if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
            raise TargetError(f"{path}: {name} must be a list of objects")
    if not isinstance(data.get("instructions"), str | None):
        raise TargetError(f"{path}: instructions must be text or null")
    return data


def _raise(error: OSError) -> None:
    raise error


def _sources(root: Path) -> tuple[dict[str, str], tuple[str, ...]]:
    sources: dict[str, str] = {}
    skipped: list[str] = []
    for folder, folders, files in os.walk(root, onerror=_raise):
        here = Path(folder)
        skipped += [
            (here / d).relative_to(root).as_posix() for d in folders if d in SKIPPED_FOLDERS
        ]
        folders[:] = sorted(d for d in folders if d not in SKIPPED_FOLDERS)
        python = [name for name in files if name.lower().endswith((".py", ".pyw"))]
        for name in [*folders, *sorted(python)]:
            if (here / name).is_symlink():
                raise TargetError(f"{here / name}: symbolic links are not followed")
        for name in sorted(python):
            path = here / name
            sources[path.relative_to(root).as_posix()] = _read(path)
    return sources, tuple(sorted(skipped))
