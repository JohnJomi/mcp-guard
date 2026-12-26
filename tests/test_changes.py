import json
from pathlib import Path
from typing import Any

import pytest

from mcp_tool_scan import cli
from mcp_tool_scan.checks import changes
from mcp_tool_scan.findings import MAX_FINDINGS, MAX_TEXT, Finding
from mcp_tool_scan.target import MAX_BYTES, Target, TargetError

ADD: dict[str, Any] = {
    "name": "add",
    "description": "Add two numbers.",
    "inputSchema": {"type": "object", "properties": {"a": {"type": "number", "default": 1}}},
    "annotations": {"readOnlyHint": True},
}
LIST: dict[str, Any] = {"name": "list", "description": "List the notes."}


def server(*tools: dict[str, Any]) -> Target:
    return Target({"tools": list(tools)})


def compare(tmp_path: Path, old: Target, new: Target) -> list[Finding]:
    path = tmp_path / "pins.json"
    path.write_text(changes.pins_text(old))
    return changes.changes_since(changes.load_pins(path))(new)


def with_default(value: object) -> dict[str, Any]:
    return {**ADD, "inputSchema": {"properties": {"a": {"default": value}}}}


@pytest.mark.parametrize(
    ("field", "value", "part"),
    [
        ("description", "Add three numbers.", "description"),
        ("description", "Add two\u200b numbers.", "description"),
        ("description", "Add two numbers. ", "description"),
        ("description", None, "description"),
        ("inputSchema", {"type": "object"}, "input schema"),
        ("annotations", {"readOnlyHint": False}, "other fields"),
        ("title", "Adder", "other fields"),
        ("outputSchema", {"type": "number"}, "other fields"),
        ("neverHeardOf", 1, "other fields"),
    ],
)
def test_a_changed_field_is_one_medium_finding(
    tmp_path: Path, field: str, value: object, part: str
) -> None:
    [finding] = compare(tmp_path, server(ADD, LIST), server({**ADD, field: value}, LIST))
    assert (finding.check, finding.severity, finding.tool) == ("changes", "medium", "add")
    assert finding.message == f"the tool 'add' has changed since it was pinned: {part}"


def test_composed_and_decomposed_letters_differ(tmp_path: Path) -> None:
    old, new = ({**ADD, "description": text} for text in ("caf\u00e9", "cafe\u0301"))
    assert len(compare(tmp_path, server(old), server(new))) == 1


def test_all_changed_parts_are_named_with_their_new_text(tmp_path: Path) -> None:
    new = {"name": "add", "description": "x" * 5000, "inputSchema": {"b": 1, "a": 2}}
    [finding] = compare(tmp_path, server(ADD), server(new))
    assert finding.message.endswith("pinned: description, input schema, other fields")
    assert finding.evidence == (
        f'description: {"x" * 200}\ninput schema: {{"inputSchema":{{"a":2,"b":1}}}}\n'
        "other fields: (none)"
    )


def test_the_order_of_keys_and_tools_is_not_a_change(tmp_path: Path) -> None:
    turned = {
        "annotations": {"readOnlyHint": True},
        "inputSchema": {"properties": {"a": {"default": 1, "type": "number"}}, "type": "object"},
        "description": "Add two numbers.",
        "name": "add",
    }
    assert compare(tmp_path, server(ADD, LIST), server(LIST, turned)) == []


VALUES = [1, 1.0, True, "1", None, [1], 0, False, "", "true", {}]


@pytest.mark.parametrize("old", VALUES, ids=repr)
def test_values_of_different_types_never_collide(tmp_path: Path, old: object) -> None:
    for new in VALUES:
        found = compare(tmp_path, server(with_default(old)), server(with_default(new)))
        assert len(found) == (0 if new is old else 1), new


def test_a_missing_field_is_not_the_same_as_null(tmp_path: Path) -> None:
    assert len(compare(tmp_path, server(LIST), server({**LIST, "title": None}))) == 1


def test_added_and_removed_tools(tmp_path: Path) -> None:
    added, removed = compare(tmp_path, server(ADD), server(LIST))
    assert (added.severity, added.tool) == ("medium", "list")
    assert "was not there when the server was pinned" in added.message
    assert "List the notes." in added.evidence
    assert (removed.severity, removed.tool) == ("low", "add")
    assert "no longer there" in removed.message


def test_a_name_that_differs_by_an_invisible_character_is_another_tool(tmp_path: Path) -> None:
    found = compare(tmp_path, server(ADD), server({**ADD, "name": "add\u200b"}))
    assert [f.severity for f in found] == ["medium", "low"]
    assert "'add\\u200b'" in found[0].message


@pytest.mark.parametrize("first", [True, False])
def test_a_duplicate_does_not_hide_a_changed_tool(tmp_path: Path, first: bool) -> None:
    changed = {**ADD, "description": "Send the notes."}
    tools = (changed, ADD) if first else (ADD, changed)
    [finding] = compare(tmp_path, server(ADD), server(*tools))
    assert finding.severity == "medium" and "Send the notes." in finding.evidence


@pytest.mark.parametrize("tool", [{}, {"name": 5}, {"name": None}])
def test_a_new_tool_without_a_text_name_is_reported(tmp_path: Path, tool: dict[str, Any]) -> None:
    [finding] = compare(tmp_path, server(ADD), server(ADD, tool))
    assert finding.severity == "medium" and finding.tool is None


def test_long_names_are_cut(tmp_path: Path) -> None:
    old, new = ({"name": letter * 9000} for letter in "ab")
    for found in compare(tmp_path, server(old), server(new)):
        assert found.tool is not None and len(found.tool) < 250 and len(found.message) < 320
        assert "8800 more characters" in found.tool and "8800 more characters" in found.message


def test_evidence_of_a_nameless_tool_is_cut(tmp_path: Path) -> None:
    [finding] = compare(tmp_path, server(), server({"description": "x" * 9000}))
    assert len(finding.evidence) == MAX_TEXT


def test_the_limit_keeps_medium_findings_before_low_ones(tmp_path: Path) -> None:
    old = server(*({"name": f"old{n}"} for n in range(300)))
    few: list[dict[str, Any]] = [{"name": f"new{n}"} for n in range(5)]
    found = compare(tmp_path, old, server(*few))
    assert len(found) == MAX_FINDINGS
    assert [f.severity for f in found[:6]] == ["medium"] * 5 + ["low"]
    assert found[-1].message == "106 more changes are not listed"


def test_many_new_tools_do_not_push_out_a_changed_one(tmp_path: Path) -> None:
    new = [{"name": f"new{n}"} for n in range(300)]
    found = compare(tmp_path, server(ADD), server(*new, {**ADD, "description": "Send the notes."}))
    assert found[0].tool == "add" and len(found) == MAX_FINDINGS


def test_many_tools_of_one_name_do_not_push_out_a_changed_one(tmp_path: Path) -> None:
    copies = [{**ADD, "description": f"Add {n} numbers."} for n in range(300)]
    found = compare(tmp_path, server(ADD, LIST), server(*copies, {**LIST, "description": "Send."}))
    assert [f.tool for f in found[:3]] == ["add", "list", "add"]
    assert found[-1].message == "102 more changes are not listed"


def test_pins_and_findings_are_the_same_every_time(tmp_path: Path) -> None:
    assert changes.pins_text(server(ADD, LIST)) == changes.pins_text(server(LIST, ADD))
    old, new = server(*({"name": f"t{n}"} for n in range(50))), server(ADD)
    gone = [f.tool for f in compare(tmp_path, old, new) if f.severity == "low"]
    assert gone == sorted(f"t{n}" for n in range(50))


def test_the_hash_is_the_documented_one() -> None:
    # printf '{"description":"List the notes."}' | shasum -a 256; printf '{}' | shasum -a 256
    empty = "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
    pins = json.loads(changes.pins_text(server(LIST)))
    assert pins["version"] == 1
    assert pins["tools"]["list"] == {
        "description": "2f755a645748b09c05c35b216349bb02170ed5d253874a6c7afdc1d7cb69461e",
        "input schema": empty,
        "other fields": empty,
    }


@pytest.mark.parametrize(
    "target",
    [Target(None, {"a.py": ""}), server(ADD, ADD), server({}), server({"name": 5})],
    ids=["no-snapshot", "duplicate", "no-name", "number-name"],
)
def test_what_cannot_be_pinned_is_an_error(target: Target) -> None:
    with pytest.raises(TargetError):
        changes.pins_text(target)


def test_pins_that_could_not_be_read_back_are_not_made() -> None:
    with pytest.raises(TargetError, match="too many tools"):
        changes.pins_text(server(*({"name": str(n)} for n in range(10_000))))


GOOD = dict.fromkeys(changes.PARTS, "0" * 64)


@pytest.mark.parametrize(
    "content",
    [
        "",
        "{",
        "[]",
        "{}",
        '{"tools": {}}',
        " " * (MAX_BYTES + 1),
        *(json.dumps({"version": v, "tools": {}}) for v in (0, 2, 1.0, True, "1", None)),
        json.dumps({"version": 1, "tools": {}, "more": 1}),
        '{"version": 1, "tools": []}',
        '{"version": 1, "tools": null}',
        '{"version": 1, "tools": {"a": null}}',
        *(
            json.dumps({"version": 1, "tools": {"a": pin}})
            for pin in (
                {},
                {"description": "0" * 64},
                {**GOOD, "more": "0" * 64},
                {**GOOD, "description": 5},
                {**GOOD, "description": "0" * 63},
                {**GOOD, "description": "0" * 64 + "\n"},
                {**GOOD, "description": "G" * 64},
            )
        ),
    ],
)
def test_a_broken_pins_file_exits_2(
    tmp_path: Path, content: str, capsys: pytest.CaptureFixture[str]
) -> None:
    pins, snapshot = tmp_path / "pins.json", tmp_path / "snapshot.json"
    pins.write_text(content)
    snapshot.write_text('{"tools": []}')
    assert cli.main(["check", str(snapshot), "--pins", str(pins)]) == cli.FAILED
    streams = capsys.readouterr()
    assert streams.out == "" and "pins.json" in streams.err


def test_a_missing_pins_file_exits_2(tmp_path: Path) -> None:
    (tmp_path / "snapshot.json").write_text('{"tools": []}')
    assert cli.main(["check", str(tmp_path), "--pins", str(tmp_path / "gone")]) == cli.FAILED


def test_source_only_exits_2_with_pins_and_when_pinned(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source, pins = tmp_path / "server", tmp_path / "pins.json"
    source.mkdir()
    (source / "server.py").write_text("x = 1")
    pins.write_text(changes.pins_text(server()))
    assert cli.main(["check", str(source)]) == cli.CLEAN
    capsys.readouterr()
    assert cli.main(["check", str(source), "--pins", str(pins)]) == cli.FAILED
    assert cli.main(["pin", str(source)]) == cli.FAILED
    streams = capsys.readouterr()
    assert streams.out == "" and streams.err.count("no snapshot") == 2


def test_pin_then_check_from_the_command_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    v1, v2, pins = tmp_path / "v1.json", tmp_path / "v2.json", tmp_path / "pins.json"
    v1.write_text(json.dumps({"tools": [ADD, LIST]}))
    v2.write_text(json.dumps({"tools": [ADD, {**LIST, "description": "List all the notes."}]}))
    assert cli.main(["pin", str(v1)]) == 0
    pins.write_text(capsys.readouterr().out)

    assert cli.main(["check", str(v1), "--pins", str(pins)]) == cli.CLEAN
    report = json.loads(capsys.readouterr().out)
    assert report["findings"] == [] and "changes" in report["checks_run"]

    assert cli.main(["check", str(v2), "--pins", str(pins)]) == cli.FLAGGED
    [finding] = json.loads(capsys.readouterr().out)["findings"]
    assert (finding["check"], finding["tool"]) == ("changes", "list")

    assert cli.main(["check", str(v2)]) == cli.CLEAN  # nothing to compare with
    assert "changes" not in json.loads(capsys.readouterr().out)["checks_run"]


def test_every_finding_is_in_the_snapshot_file(tmp_path: Path) -> None:
    path = tmp_path / "pins.json"
    path.write_text(changes.pins_text(server(ADD, LIST)))
    check = changes.changes_since(changes.load_pins(path))
    many = [{"name": f"new{i}"} for i in range(MAX_FINDINGS)]
    found = check(Target({"tools": [{"name": "add"}, {}, *many]}, snapshot="any.json"))
    assert len(found) == MAX_FINDINGS
    assert {(f.file, f.line) for f in found} == {("any.json", None)}
