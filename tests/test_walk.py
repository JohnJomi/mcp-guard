from typing import Any

from mcp_tool_scan.checks.walk import texts


def found(metadata: dict[str, Any]) -> dict[tuple[str, str], tuple[str | None, str]]:
    return {(str(t.place), t.text): (t.tool, t.kind) for t in texts(metadata)}


def test_every_place_an_instruction_can_sit_is_listed() -> None:
    seen = found(
        {
            "instructions": "top",
            "tools": [
                {
                    "name": "paint",
                    "title": "T",
                    "description": "D",
                    "inputSchema": {
                        "properties": {
                            "colour": {"default": "red", "enum": ["red", 3], "description": "C"}
                        }
                    },
                    "annotations": {"title": "A"},
                }
            ],
            "prompts": [{"name": "p", "arguments": [{"name": "arg"}]}],
            "resources": [{"uri": "u://x"}],
            "unexpected": {"deep": ["odd"]},
        }
    )
    schema = "tools[0].inputSchema.properties.colour"
    assert seen[("instructions", "top")] == (None, "text")
    assert seen[("tools[0].name", "paint")] == ("paint", "name")
    assert seen[("tools[0].title", "T")] == seen[("tools[0].description", "D")]
    assert seen[(schema, "colour")] == ("paint", "name")
    assert seen[(f"{schema}.default", "red")] == ("paint", "value")
    assert seen[(f"{schema}.enum[0]", "red")] == ("paint", "value")
    assert seen[(f"{schema}.description", "C")] == ("paint", "text")
    assert seen[("tools[0].annotations.title", "A")] == ("paint", "text")
    assert seen[("prompts[0].arguments[0].name", "arg")] == (None, "name")
    assert seen[("resources[0].uri", "u://x")] == (None, "text")
    assert seen[("unexpected.deep[0]", "odd")] == (None, "text")


def test_a_parameter_named_like_a_schema_word_is_still_a_parameter() -> None:
    names = {"default": {"description": "one"}, "properties": {"description": "two"}}
    seen = found({"tools": [{"name": "t", "inputSchema": {"properties": names}}]})
    place = "tools[0].inputSchema.properties"
    assert seen[(f"{place}.default", "default")] == ("t", "name")
    assert seen[(f"{place}.default.description", "one")] == ("t", "text")
    assert seen[(f"{place}.properties.description", "two")] == ("t", "text")


def test_empty_and_non_text_values_and_odd_tool_names_are_harmless() -> None:
    seen = found({"tools": [{"name": 5, "description": "  ", "x": None, "y": True, "z": 1.5}]})
    assert {text for _, text in seen} == {"name", "description", "x", "y", "z"}
    assert all(tool is None for tool, _ in seen.values())


def test_very_deep_nesting_is_walked_to_the_end() -> None:
    deep: Any = "bottom"
    for _ in range(5000):
        deep = [deep]
    assert [t.text for t in texts({"tools": [], "x": deep})] == ["bottom"]


def test_the_field_of_a_text_is_its_place_without_list_indexes() -> None:
    [_, _, direct, listed] = texts({"tools": [], "x": {"a": "one", "b": [["two"]]}})
    assert direct.place is direct.field and str(direct.field) == "x.a"
    assert (str(listed.place), str(listed.field)) == ("x.b[0][0]", "x.b")
