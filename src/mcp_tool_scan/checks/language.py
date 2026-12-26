"""Say whether the English word rules can read a text.

Languages are not told apart. The only question is whether a text is English, and two signs must
agree that it is not. First, few of its words are among the very common English ones. Terse
English ("Compress large images") fails that too, so there must also be a sign of another
language: a letter with an accent, a word of up to three letters that is not an English one, or
an ending in a, i, o or u, which English has only in borrowed words. Capitalised words are not
signs, as they are often names.
The limits below are choices tried on hand-written sentences, not measured statistics.
"""

import re
from collections.abc import Iterator

from mcp_tool_scan.checks.characters import Hit
from mcp_tool_scan.checks.normalise import unmasked

LATIN = "A-Za-z\u00c0-\u00d6\u00d8-\u00f6\u00f8-\u024f\u0300-\u036f\u1e00-\u1eff"

# Words that hold English sentences together, then words that short tool descriptions use instead
# ("List open issues"). A word shared with another language only makes a note less likely.
_ENGLISH = frozenset(
    """
    the a an and or of to in is for with from by this that these those it its as be are was not if
    on at you your when which will can must should into than then only all any each every no but
    has have does more how what where who they their there we our may per out up between before
    after about over under without my onto
    return returns get gets set sets list lists search find create creates update updates delete
    deletes read reads write writes send sends show shows check checks add adds remove removes run
    runs open use uses used using given new first last name names file files value values number
    string user users text data line lines
    """.split()
)
# Other short words of English and of computing, which are no sign of another language.
_SHORT = frozenset(
    """
    id ids url uri api app cpu gpu ram env var dir log max min avg sum key row col tag tab pin
    bit hex int raw old big low top end day ago now via non sub pre re eg ie ok yes us he she
    him her his am go so off own two one six ten see say ask let put cut try fix map zip tar
    ai ui io os ip web net bot job bug doc git age due few lot far fee pay buy tax car box bar
    pie red hot dry wet air sea sky sun eye art ad ads cat dog x z n k dev pod org cli lib bin
    usr apt pip gem jar exe iso uid gid pid arg opt vue ide orm ini sha rsa aes mac cve img
    gif ico pub ack seq idx obj len abs mod exp cos sin tan era eta mix egg ice oil gas bus
    van men eat ate sit sat won win did got saw led met ran why nor yet aim arm bad bed bid
    cap cup dot ear gap hit ill kid lab law leg lie lip mad nut odd pan pen pet pot rid rob
    sad tie toy war way wed zoo etc aws yml usb
    """.split()
)
# Borrowed or shortened words with an ending that is otherwise rare in English.
_BORROWED = frozenset(
    """
    data metadata media multimedia schema schemata camera area idea extra formula quota criteria
    beta alpha gamma delta lambda sigma theta java lava pizza pasta drama opera comma era agenda
    replica visa saga trivia video audio radio studio ratio portfolio scenario info memo demo
    photo logo auto macro micro nano zero hero echo undo redo todo repo crypto turbo retro mono
    stereo piano tempo solo cargo hello also pseudo proto tomato potato dynamo mango emoji wifi
    multi semi mini anti taxi menu thou gnu mega ultra meta kilo giga
    """.split()
)
_SHARE = 0.25
_ENOUGH = 4  # words needed before a missing English word means anything
_NOTE = 5
_VOWELS = frozenset("aeiouy")

# Everything typed without a space, so that a path or an identifier is judged as a whole.
_CHUNK = re.compile(f"[!-~{LATIN}\u2019]+")
_WORD = re.compile(f"[{LATIN}]+(?:['\u2019-][{LATIN}]+)*")
_OTHER = re.compile(rf"[^\W\d_{LATIN}]+")
_CODE = re.compile(r"`[^`\n]{1,200}`")
_EDGES = "!\"#%&'()*+,-.:;<=>?[]^{|}\u2019"

# Marks that end a sentence. Only the scripts that write no space after them may do without one.
_END = re.compile(
    "(?<=[.!?;\u037e\u0589])\\s+"
    "|(?<=[\u3002\uff01\uff1f\uff1b\uff61\u0964\u0965\u061f\u061b\u06d4\u1362\u17d4\u104b])"
    "|\n\\s*\n"
    # A new list item, or "name:" as in the "Args:" part of a docstring.
    "|\n(?=[ \t]{0,20}(?:[-*\u2022]|\\d{1,3}[.)]"
    "|[`'\"]?\\w{1,60}[`'\"]?[ ]?(?:\\([^()\n]{0,60}\\))?[:\uff1a]))"
)


def sentences(text: str) -> list[str]:
    """Split before any normalisation, which would turn a wide "?" into one without a space."""
    return [part for part in _END.split(text) if part.strip()]


def _is_foreign(word: str) -> bool:
    if not word.isascii():
        return any(char.isalpha() and not char.isascii() for char in word)
    # Without a vowel it is an abbreviation, such as "png".
    known = word in _ENGLISH or word in _SHORT
    if len(word) <= 3:
        return not known and (len(word) == 1 or not _VOWELS.isdisjoint(word))
    return word[-1] in "aiou" and word not in _BORROWED and not known


def _signs(words: list[str], start: bool = True) -> int:
    """Count signs of another language, leaving out capitalised words, which may be names.

    They do count at the start of a sentence, and in text that is all capitals.
    """
    shouted = all(word.isupper() for word in words)
    return sum(
        _is_foreign(word.lower())
        for number, word in enumerate(words)
        if (start and number == 0) or shouted or not word[0].isupper()
    )


def _is_english(words: list[str], others: int = 0) -> bool:
    """Judge Latin `words` and a number of `others`, which are words in another script."""
    common = sum(word.lower() in _ENGLISH for word in words)
    signs = others + _signs(words)
    if common >= _SHARE * (len(words) + others):
        # Mixed text can borrow many English words, but its own then still outnumber them.
        return signs <= max(common, 2)
    # Beside an English word, one odd word may be a term, such as "pod" or "caf\u00e9".
    return signs < (2 if common else 1)


def _split(text: str) -> tuple[list[str], int]:
    """Return the Latin words, and roughly how many words are in another script."""
    text = _CODE.sub(" ", text)
    found = [core for chunk in _CHUNK.findall(text) if _WORD.fullmatch(core := chunk.strip(_EDGES))]
    # Some scripts put no space between words, so a long run counts as several.
    return found, sum(1 + len(run) // 4 for run in _OTHER.findall(text))


def unreadable(sentence: str) -> bool | None:
    """Say whether the word rules cannot read this, or None if there is too little to tell."""
    found, others = _split(sentence)
    if len(found) + others < (2 if others else _ENOUGH):
        return None
    return not _is_english(found, others)


def has_foreign_word(text: str, start: bool) -> bool:
    """Look for a sign of another language in part of a sentence, or in its start."""
    found, others = _split(text)
    return others > 0 or _signs(found, start) > 0


def _prose(sentence: str) -> list[str]:
    """Return the words of running Latin text, without names, code and lists of single words."""
    kept: list[str] = []
    run: list[str] = []
    fresh = True  # a capital at the start of a run is not a sign of a name
    last = 0
    text = _CODE.sub(" | ", sentence)
    for match in _CHUNK.finditer(text):
        chunk = match.group()
        core = chunk.strip(_EDGES)
        word = _WORD.fullmatch(core)
        apart = text[last : match.start()].strip() != ""
        if not word or apart or chunk[0] in _EDGES:
            kept += run if len(run) > 2 else []
            run, fresh = [], True
        last = match.end()
        if word and (core.islower() or (fresh and core[1:].islower()) or len(core) == 1):
            run.append(core)
        fresh = False
        if chunk[-1] in _EDGES:
            kept += run if len(run) > 2 else []
            run, fresh = [], True
    return kept + (run if len(run) > 2 else [])


def language_hits(text: str) -> Iterator[Hit]:
    """Note other languages in Latin letters. Other scripts are noted in characters.py."""
    for sentence in sentences(unmasked(text)):
        words = _prose(sentence)
        if len(words) >= _NOTE and not _is_english(words):
            message = "text that does not look like English, which the word rules cannot read"
            yield "low", message, sentence.strip()[:120]
            return
