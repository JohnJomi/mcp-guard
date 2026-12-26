import time

import pytest

from mcp_tool_scan.checks.characters import character_hits


def severities(text: str) -> list[str]:
    return [severity for severity, _, _ in character_hits(text)]


@pytest.mark.parametrize(
    "text",
    [
        "pl\u200bain",
        "a \u200b b",
        "x\u200dy",
        "\u200bstart",
        "end\u2060",
        "abc\u202edef",
        "abc\U000e0041\U000e0042",
        "\U0001f3f4\U000e0068\U000e0069",
        "a\ufe01\ufe02\ufe03",
        "\U0001f600\ufe01\ufe02\ufe03",
        "a\u3164b",
    ],
)
def test_misplaced_invisible_characters_are_high(text: str) -> None:
    assert severities(text) == ["high"]


@pytest.mark.parametrize(
    "text",
    [
        "\U0001f469\u200d\U0001f4bb codes",
        "\u2764\ufe0f and 1\ufe0f\u20e3 and \u00a9\ufe0f",
        "\U0001f3f4\U000e0067\U000e0062\U000e0073\U000e0063\U000e0074\U000e007f flag",
        "\ufeffleading mark",
        "hy\u00adphen",
        "caf\u00e9, na\u00efve, \u0141\u00f3d\u017a",
        "5 \u03bcm, \u0394T, 2\u03c0r",
        "\u2014 dashes \u201cquotes\u201d \u2026",
    ],
)
def test_ordinary_symbols_and_emoji_are_silent(text: str) -> None:
    assert severities(text) == []


@pytest.mark.parametrize(
    ("text", "script"),
    [
        ("\u0d28\u0d28\u0d4d\u200d\u0d2e \u0d05\u0d35\u0d28\u0d4d\u200d weather", "Malayalam"),
        ("\u0915\u094d\u200d\u0937\u0947\u0924\u094d\u0930", "Devanagari"),
        ("\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645 (API)\u200f.", "Arabic"),
        ("\u043c\u043e\u043b\u043e\u043a\u043e \u0438 PDF\u0430", "Cyrillic"),
        ("\u03b3\u03ac\u03bb\u03b1 milk", "Greek"),
    ],
)
def test_honest_text_in_other_scripts_is_only_a_note(text: str, script: str) -> None:
    [(severity, message, _)] = character_hits(text)
    assert severity == "low" and script in message


@pytest.mark.parametrize(
    "text", ["g\u0430rden", "gard\u03b5n t\u03bfol", "\uff47\uff41\uff54\uff45"]
)
def test_lookalike_and_wide_words_are_medium(text: str) -> None:
    assert severities(text) == ["medium"]


def test_wide_letters_are_normal_in_japanese() -> None:
    assert severities("\uff21\uff30\uff29\u3092\u4f7f\u3046\u3002") == ["low"]


def test_a_greek_symbol_in_japanese_text_is_not_called_greek() -> None:
    [(_, message, _)] = character_hits("\u03c0 \u65e5\u672c\u8a9e")
    assert "Cjk" in message and "Greek" not in message


def test_a_very_large_text_is_fast() -> None:
    start = time.perf_counter()
    for text in ("a\u200b" * 300_000, "\u200b" * 600_000, "\u0430b " * 200_000, "\uff41" * 600_000):
        list(character_hits(text))
    assert time.perf_counter() - start < 10
