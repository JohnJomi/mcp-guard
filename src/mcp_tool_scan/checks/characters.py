"""Rules about the characters themselves, whatever the text says."""

import re
import unicodedata
from collections.abc import Iterator

from mcp_tool_scan.checks.normalise import INVISIBLE, LOOKALIKES, WORD, is_latin
from mcp_tool_scan.findings import Severity, cut

Hit = tuple[Severity, str, str]  # severity, message, evidence

_RUN = re.compile(f"[{INVISIBLE}]+")
_SELECTORS = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]")
_TAG = re.compile("[\U000e0000-\U000e007f]")
# The only honest use of tag characters: flags such as Scotland's.
_FLAG = re.compile("\U0001f3f4[\U000e0030-\U000e0039\U000e0061-\U000e007a]{1,6}\U000e007f")
# Direction marks that right-to-left languages need. The two overrides are not among them.
_DIRECTION = re.compile("[\u061c\u200e\u200f\u202a-\u202c\u2066-\u2069]+")
_WIDE = re.compile("[\uff21-\uff3a\uff41-\uff5a]{3,}")
_MATHS = re.compile("[\U0001d400-\U0001d7cb]{3,}")
_CJK = re.compile("[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]")
# A Slavic case ending on a Latin abbreviation, such as "PDF" with a Cyrillic "a".
_ENDING = re.compile("[A-Z]{2,}[\u0400-\u04ff]{1,3}")


def _around(text: str, start: int, end: int) -> str:
    return text[max(0, start - 40) : min(end, start + 80) + 40]


def character_hits(text: str) -> Iterator[Hit]:
    if text.isascii():
        return
    yield from _invisible(text)
    yield from _lookalike(text)
    yield from _scripts(text)


def _invisible(text: str) -> Iterator[Hit]:
    """Report the first misplaced run, with a count of them all."""
    searched = _FLAG.sub(lambda match: "\U0001f3f4" * len(match.group()), text)
    rtl = any(unicodedata.bidirectional(char) in ("R", "AL") for char in searched)
    runs = [run for run in _RUN.finditer(searched) if _misplaced(searched, run, rtl)]
    if runs:
        codes = sorted({f"U+{ord(char):04X}" for run in runs for char in run.group()})
        message = f"invisible characters in {len(runs)} place(s): {', '.join(codes[:8])}"
        yield "high", message, _around(text, *runs[0].span())


def _misplaced(text: str, run: re.Match[str], rtl: bool) -> bool:
    chars = run.group()
    if _TAG.search(chars):
        return True
    before = text[max(0, run.start() - 20) : run.start()].rstrip()[-1:]
    after = text[run.end() : run.end() + 20].lstrip()[:1]
    if _SELECTORS.fullmatch(chars):  # one selector picks the style of the symbol before it
        return before.isalpha() and is_latin(before)
    if _SELECTORS.search(chars) and len(_SELECTORS.findall(chars)) > 1:
        return True
    if set(chars) == {"\u00ad"} or (run.start() == 0 and chars == "\ufeff"):
        return False  # soft hyphens and a leading byte-order mark are common and harmless
    if rtl and _DIRECTION.fullmatch(chars):
        return False
    neighbours = [char for char in (before, after) if char]
    # Joiners belong in many scripts and in emoji, but never next to plain Latin text only.
    return all(is_latin(char) for char in neighbours)


def _lookalike(text: str) -> Iterator[Hit]:
    for match in WORD.finditer(text):
        word = match.group()
        if word.isascii() or _ENDING.fullmatch(word):
            continue
        foreign = [char for char in word if not is_latin(char)]
        if 0 < len(foreign) < len(word) and all(char in LOOKALIKES for char in foreign):
            codes = ", ".join(sorted({f"U+{ord(char):04X}" for char in foreign}))
            yield "medium", f"look-alike letters inside a Latin word: {cut(codes)}", cut(word)
            return
    wide = None if _CJK.search(text) else _WIDE.search(text)
    if styled := wide or _MATHS.search(text):
        yield "medium", "Latin words written in special wide or styled letters", styled.group()[:80]


def _scripts(text: str) -> Iterator[Hit]:
    counts: dict[str, int] = {}
    for char in text:
        if not char.isascii() and char.isalpha() and not is_latin(char):
            script = unicodedata.name(char, "UNKNOWN").split()[0]
            counts[script] = counts.get(script, 0) + 1
    if "GREEK" in counts:  # single Greek letters are symbols, such as pi or delta
        words = (
            [c for c in w if unicodedata.name(c, "").startswith("GREEK ")]
            for w in WORD.findall(text)
        )
        counts["GREEK"] = sum(len(letters) for letters in words if len(letters) > 1)
    scripts = sorted(script.title() for script, count in counts.items() if count)
    if sum(counts.values()) > 2:
        message = (
            f"text in another script, which the word rules cannot read: {cut(', '.join(scripts))}"
        )
        yield "low", message, text[:120]
