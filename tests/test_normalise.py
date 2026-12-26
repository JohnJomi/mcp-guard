import base64

import pytest

from mcp_tool_scan.checks.normalise import LOOKALIKES, decoded, plain, words


def b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("p\u200bl\u200da\u2060in\ufeff", "plain"),
        ("".join(chr(0xE0000 + ord(c)) for c in "hi you"), "hi you"),
        ("\u0440l\u0430in", "plain"),
        ("\u0441\u043e\u0440\u0443", "copy"),
        ("\uff50\uff4c\uff41\uff49\uff4e", "plain"),
        ("\U0001d429\U0001d425ain", "plain"),
        ("pl\u00e1in", "plain"),
        ("p\u200bl\u0430\u0301in", "plain"),
    ],
    ids=["zero-width", "tags", "mixed", "whole-word", "wide", "maths", "accent", "combined"],
)
def test_disguises_are_undone(text: str, expected: str) -> None:
    assert plain(text) == expected


@pytest.mark.parametrize(
    "text",
    ["\u043c\u043e\u043b\u043e\u043a\u043e", "\u0d2e\u0d32\u0d2f\u0d3e\u0d33\u0d02", "abc 1"],
)
def test_honest_words_are_left_alone(text: str) -> None:
    assert plain(text) == text


def test_every_lookalike_becomes_one_latin_letter() -> None:
    assert all(value.isascii() and value.isalpha() for value in LOOKALIKES.values())


def test_names_are_split_into_words() -> None:
    assert words("open_the-fileNow  please") == "open the file Now please"


def test_base64_is_decoded_wherever_it_sits() -> None:
    message = "the garden gate is open"
    assert decoded(f"note: {b64(message)}, thanks") == [message]
    assert decoded(b64(message).rstrip("=")) == [message]
    odd = "wide \u00ff\u00fe?? caf\u00e9 ~~~ \u200b"
    assert decoded(base64.urlsafe_b64encode(odd.encode()).decode()) == [odd]
    assert decoded("\u200b".join(b64(message))) == [message]


@pytest.mark.parametrize(
    "text",
    [
        "",
        "short",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "averyveryverylongwordwithoutanyspaces",
        "123e4567-e89b-12d3-a456-426614174000",
        "A" * 21 + "===",
    ],
)
def test_hashes_ids_and_broken_base64_decode_to_nothing(text: str) -> None:
    assert decoded(text) == []
