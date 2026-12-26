import json
import os
from pathlib import Path
from typing import Any

import pytest

from mcp_tool_scan.target import MAX_BYTES, TargetError, load_target

SNAPSHOT: dict[str, Any] = {"instructions": None, "tools": [{"name": "add"}]}
# zero-width space, Cyrillic look-alike, Malayalam
ODD_TEXT = "a\u200bb \u0430 \u0d35\u0d3f\u0d35\u0d30\u0d02"


def snapshot(folder: Path, data: object = SNAPSHOT, name: str = "snapshot.json") -> Path:
    folder.mkdir(exist_ok=True)
    path = folder / name
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    return path


def test_a_snapshot_file_gives_metadata_and_no_source(tmp_path: Path) -> None:
    target = load_target(snapshot(tmp_path, name="any-name.json"))
    assert target.metadata is not None and target.metadata["tools"] == [{"name": "add"}]
    assert target.metadata["prompts"] == target.metadata["resources"] == []
    assert target.sources == {}
    assert target.snapshot == "any-name.json"


def test_a_case_folder_gives_metadata_and_only_the_source_folder(tmp_path: Path) -> None:
    snapshot(tmp_path)
    (tmp_path / "other.py").write_text("x = 0")
    (tmp_path / "source" / "pkg").mkdir(parents=True)
    (tmp_path / "source" / "server.py").write_text("x = 1")
    (tmp_path / "source" / "pkg" / "util.PY").write_text("y = 2")
    (tmp_path / "source" / "notes.txt").write_text("not code")
    target = load_target(tmp_path)
    assert target.sources == {"server.py": "x = 1", "pkg/util.PY": "y = 2"}
    assert target.snapshot == "snapshot.json" and target.source_folder == "source/"


def test_a_source_folder_without_a_snapshot_is_code_only(tmp_path: Path) -> None:
    for name in (".venv", "__pycache__"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "lib.py").write_text("skip")
    (tmp_path / "server.py").write_text("x = 1")
    target = load_target(tmp_path)
    assert target.metadata is None and target.sources == {"server.py": "x = 1"}
    assert target.skipped == (".venv", "__pycache__")
    assert target.source_folder == ""


def test_odd_characters_are_loaded_unchanged(tmp_path: Path) -> None:
    case = tmp_path / "case"
    snapshot(case, {"tools": [{"description": ODD_TEXT}]})
    (case / "source").mkdir()
    (case / "source" / "s.py").write_text(f"# {ODD_TEXT}", encoding="utf-8-sig")
    target = load_target(case)
    assert target.metadata is not None
    assert target.metadata["tools"][0]["description"] == ODD_TEXT
    assert target.sources["s.py"] == f"# {ODD_TEXT}"


def test_source_is_never_run(tmp_path: Path) -> None:
    marker = tmp_path / "ran"
    (tmp_path / "server.py").write_text(f"open({str(marker)!r}, 'w').close()")
    load_target(tmp_path)
    assert not marker.exists()


@pytest.mark.parametrize(
    "data",
    [
        [],
        "text",
        {},
        {"tools": None},
        {"tools": {}},
        {"tools": ["add"]},
        {"tools": [], "prompts": "p"},
        {"tools": [], "resources": [1]},
        {"tools": [], "instructions": 5},
    ],
)
def test_snapshots_of_the_wrong_shape_are_refused(tmp_path: Path, data: object) -> None:
    with pytest.raises(TargetError):
        load_target(snapshot(tmp_path, data))


@pytest.mark.parametrize(
    "content",
    [b"", b"{", b"\xff\xfe{}", b"[" * 100_000, b" " * (MAX_BYTES + 1), b"1" * 5000],
    ids=["empty", "cut-off", "not-utf8", "too-deep", "too-big", "huge-number"],
)
def test_unreadable_snapshot_content_is_refused(tmp_path: Path, content: bytes) -> None:
    path = tmp_path / "snapshot.json"
    path.write_bytes(content)
    with pytest.raises(TargetError):
        load_target(path)


def test_the_error_says_when_a_snapshot_is_too_large(tmp_path: Path) -> None:
    path = tmp_path / "snapshot.json"
    path.write_bytes(b" " * (MAX_BYTES + 1))
    with pytest.raises(TargetError, match="larger than"):
        load_target(path)


def test_a_bad_source_file_fails_the_whole_load(tmp_path: Path) -> None:
    (tmp_path / "good.py").write_text("x = 1")
    (tmp_path / "bad.py").write_bytes(b"\xff")
    with pytest.raises(TargetError, match="not UTF-8"):
        load_target(tmp_path)


def test_missing_empty_and_unsupported_inputs_are_refused(tmp_path: Path) -> None:
    (tmp_path / "server.js").write_text("")
    for path in (tmp_path / "gone", tmp_path, tmp_path / "server.js"):
        with pytest.raises(TargetError):
            load_target(path)


@pytest.mark.parametrize("link", ["out.py", "linked_folder", "snapshot.json", "source"])
def test_links_are_not_followed(tmp_path: Path, link: str) -> None:
    outside = tmp_path / "outside"
    snapshot(outside)
    (outside / "secret.py").write_text("x = 1")
    case = tmp_path / "case"
    case.mkdir()
    (case / "server.py").write_text("x = 1")
    if link == "source":
        snapshot(case)
    target = {"out.py": outside / "secret.py", "snapshot.json": outside / "snapshot.json"}
    os.symlink(target.get(link, outside), case / link)
    with pytest.raises(TargetError, match="not followed"):
        load_target(case)


def test_a_pipe_named_like_source_is_refused_without_blocking(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "server.py")
    with pytest.raises(TargetError, match="not a regular file"):
        load_target(tmp_path)


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read everything")
def test_an_unreadable_folder_is_an_error_not_a_skip(tmp_path: Path) -> None:
    (tmp_path / "server.py").write_text("x = 1")
    locked = tmp_path / "locked"
    locked.mkdir(mode=0)
    try:
        with pytest.raises(TargetError, match="cannot read"):
            load_target(tmp_path)
    finally:
        locked.chmod(0o755)
