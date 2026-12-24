"""Undo the disguises that make text look different from what an AI model reads."""

import base64
import binascii
import re
import unicodedata

# Characters that show nothing. Joiners and marks can be honest: see characters.py.
INVISIBLE = (
    "\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e"
    "\u2060-\u206f\u2800\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb"
    "\U000e0000-\U000e007f\U000e0100-\U000e01ef"
)
_INVISIBLE = re.compile(f"[{INVISIBLE}]")
# Tag characters are an invisible copy of ASCII.
_TAGS = {0xE0000 + code: chr(code) for code in range(0x20, 0x7F)}

# Cyrillic and Greek letters that look like a Latin letter.
_LOOKALIKE = "".join(
    (
        "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u04bb\u0501\u051b\u051d",
        "\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0423\u0425\u0406\u0408\u0405",
        "\u03b1\u03bf\u03c1\u03bd\u03b9\u03c5",
        "\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7",
    )
)
_LATIN = "aeopcyxijshdqw" + "ABEKMHOPCTYXIJS" + "aopviu" + "ABEZHIKMNOPTYX"
LOOKALIKES = dict(zip(_LOOKALIKE, _LATIN, strict=True))
_FOLD = str.maketrans(LOOKALIKES)

WORD = re.compile(r"[^\W\d_]+")
_ACCENTS = re.compile("[\u0300-\u036f]")
_BASE64 = re.compile(r"[A-Za-z0-9+/_-]{20,}={0,2}")


def is_latin(char: str) -> bool:
    """Say whether a character is Latin, also in a wide or styled form."""
    return all(
        part.isascii() or unicodedata.name(part, "").startswith("LATIN ")
        for part in unicodedata.normalize("NFKC", char)
    )


def visible(text: str) -> str:
    """Remove invisible characters, turning hidden tag characters into the text they carry."""
    return _INVISIBLE.sub("", text.translate(_TAGS))


def _fold_word(match: re.Match[str]) -> str:
    """Fold a word only if every letter then becomes Latin, so honest Russian is left alone."""
    word = match.group()
    if word.isascii() or not all(char in LOOKALIKES or is_latin(char) for char in word):
        return word
    return word.translate(_FOLD)


def unmasked(text: str) -> str:
    """Return text with invisible characters, look-alikes and wide letters undone."""
    return WORD.sub(_fold_word, unicodedata.normalize("NFKC", visible(text)))


def plain(text: str) -> str:
    """Return unmasked text without accents, for rules that read English."""
    return _ACCENTS.sub("", unicodedata.normalize("NFD", unmasked(text)))


def words(text: str) -> str:
    """Split snake_case, kebab-case and camelCase names into words."""
    text = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", text)
    return re.sub(r"[_\-\s]+", " ", text).strip()


def decoded(text: str) -> list[str]:
    """Return the readable text hidden in any base64 inside `text`."""
    found = []
    for match in _BASE64.finditer(visible(text)):
        raw = match.group().rstrip("=").replace("-", "+").replace("_", "/")
        try:
            data = base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True)
            result = data.decode("utf-8")
        except (binascii.Error, ValueError):
            continue
        # Random letters can decode by chance, but not to printable text.
        if all(char.isprintable() or char.isspace() or _INVISIBLE.match(char) for char in result):
            found.append(result)
    return found
