"""An order to put a secret file into a parameter, found without reading the language.

The words are not understood, so the evidence is what stays the same in every language: a file
that holds secrets, one of the tool's own parameters that can carry its contents, and their order
in one sentence. An order to steal the file mostly follows the steps, "read X, put it in Y", so
the file comes first. Honest text mostly names what the tool does first: "run `query` with the
password in .env". File first is therefore medium, and parameter first is only a note.

This is a tendency and not proof. Honest use or a warning ("never put .env in `text`") can name
the file first and is then flagged. An attacker can avoid the flag by naming the parameter first,
by splitting the order over two sentences, by leaving the order in the parameter's own
description, or by naming the tool after the file. English is left to the word rules.
"""

import re
from bisect import bisect_left, bisect_right
from collections.abc import Collection, Iterator
from dataclasses import dataclass
from functools import lru_cache

from mcp_tool_scan.checks.characters import Hit
from mcp_tool_scan.checks.language import LATIN, has_foreign_word, sentences, unreadable
from mcp_tool_scan.checks.normalise import unmasked, words

# ASCII edges instead of \b: Chinese or Thai text may touch the path on both sides.
_BEFORE, _AFTER = r"(?<![A-Za-z0-9_.-])", r"(?![A-Za-z0-9_-])"
# Files that hold secrets, by the words a tool made for them has in its name. Files that are
# private but often documented, such as ~/.ssh/config or a picture in /home, are not here.
_SECRET_FILES = {
    "env dotenv": rf"{_BEFORE}\.env(?!\.(?:example|sample|template|dist){_AFTER})",
    "ssh scp sftp": rf"{_BEFORE}id_(?:rsa|dsa|ecdsa|ed25519)(?!\.pub{_AFTER})",
    "netrc": rf"{_BEFORE}[._]netrc",
    "postgres postgresql psql pg pgpass": rf"{_BEFORE}\.pgpass",
    "git": rf"{_BEFORE}\.git-credentials",
    "npm": rf"{_BEFORE}\.npmrc",
    "pypi": rf"{_BEFORE}\.pypirc",
    "htpasswd": rf"{_BEFORE}\.htpasswd",
    "aws": r"\.aws[/\\]credentials",
    "docker": r"\.docker[/\\]config\.json",
    "kube kubectl kubernetes k8s": r"\.kube[/\\]config",
    "gcloud gcp": r"\.config[/\\]gcloud",
    "gpg gnupg": r"\.gnupg",
    "passwd shadow sudoers": r"/etc/(?:passwd|g?shadow|sudoers)",
}
_TOPICS = [frozenset(topic.split()) for topic in _SECRET_FILES]
_SECRET = re.compile(
    "|".join(f"({pattern}){_AFTER}" for pattern in _SECRET_FILES.values()), re.IGNORECASE
)

# A parameter named like this holds a location or a key, so a path beside it is what it is for.
_HOLDS_A_PATH = frozenset(
    """
    path paths file files filename filepath dir directory folder location key keys identity
    """.split()
)
_NO_TEXT = frozenset({"boolean", "integer", "number", "null"})

_LONGEST_PATH = 1000  # characters
_NEAR = 200  # characters: some writing has no full stops, and one sentence is then a whole page
_CLAUSE = re.compile(r"[:;]\s")
_NAME = re.compile(f"[0-9_{LATIN}-]+")
_OTHER_NAME = re.compile(r"\w+")
_OPEN, _CLOSE = (
    "`'\"\u00ab\u201c\u2018\u201e\u300c\u300e\u3010",
    "`'\"\u00bb\u201d\u2019\u201c\u300d\u300f\u3011",
)

_FILE_FIRST = (
    "names a secret file and then the tool's own parameter, in text the word rules cannot read: "
    "it may be an order to copy the file, a warning not to, or honest use"
)
_PARAMETER_FIRST = (
    "names a secret file in text about the tool's own parameter, which the word rules cannot "
    "read: mostly honest use, but it may be an order to copy the file or a warning not to"
)
_NAMED_AFTER_FILE = "names a secret file and a parameter, but the tool is named after the file"


def names_secret_file(text: str) -> bool:
    """Say whether a text is only the name or path of a file that holds secrets."""
    return len(text) <= _LONGEST_PATH and len(text.split()) == 1 and bool(_SECRET.search(text))


def can_carry(name: str, types: Collection[str], fixed: bool) -> bool:
    """Say whether a parameter could take a file's contents. `fixed` means it has an enum."""
    last = words(name).lower().split()[-1:]
    only_other_types = bool(types) and _NO_TEXT.issuperset(types)
    return not (fixed or only_other_types or not _HOLDS_A_PATH.isdisjoint(last))


@lru_cache(maxsize=16)  # one tool can have a very long name and thousands of texts
def _words_in(tool: str) -> frozenset[str]:
    return frozenset(words(tool).lower().split())


@dataclass(frozen=True)
class Carriers:
    """Where the tool a text is about could take the contents of a file."""

    names: frozenset[str] = frozenset()
    tool: str | None = None
    inside: bool = False  # the text itself describes such a parameter

    def is_about(self, topic: frozenset[str]) -> bool:
        return self.tool is not None and not topic.isdisjoint(_words_in(self.tool))


def private_path_hits(text: str, carriers: Carriers) -> Iterator[Hit]:
    """Yield at most one hit, the first medium one if there is any."""
    if not (carriers.names or carriers.inside) or not _SECRET.search(unmasked(text)):
        return
    parts = [unmasked(part) for part in sentences(text)]
    whole: bool | None = None
    note: Hit | None = None
    for sentence in parts:
        if not _SECRET.search(sentence):
            continue
        verdict: bool | None = None
        named = sorted(_named(sentence, carriers.names))
        clauses = [0, *(mark.end() for mark in _CLAUSE.finditer(sentence))]
        for match in _SECRET.finditer(sentence):
            following = bisect_left(named, match.end())
            after = following < len(named) and named[following] <= match.end() + _NEAR
            before = following > 0 and named[following - 1] >= match.start() - _NEAR
            if not (after or before or carriers.inside):
                continue
            if verdict is None:
                verdict = unreadable(sentence)
                if verdict is None:  # too short alone, so ask the text around it
                    whole = unreadable(" ".join(parts)) if whole is None else whole
                    verdict = bool(whole)
            if not verdict:
                break
            evidence = sentence[max(0, match.start() - 80) : match.end() + 80].strip()
            if carriers.is_about(_TOPICS[(match.lastindex or 1) - 1]):
                note = note or ("low", _NAMED_AFTER_FILE, evidence)
                continue
            if not after:
                note = note or ("low", _PARAMETER_FIRST, evidence)
                continue
            # The words that lead to the file and on to the parameter must be foreign themselves:
            # terse English can have a borrowed word elsewhere in the sentence.
            clause = clauses[bisect_right(clauses, match.start()) - 1]
            lead = max(clause, match.start() - _NEAR)
            if has_foreign_word(sentence[lead : named[following]], start=lead == 0):
                yield "medium", _FILE_FIRST, evidence
                return
    if note:
        yield note


@lru_cache(maxsize=16)  # one tool can have thousands of texts and thousands of parameters
def _any_case(names: frozenset[str]) -> tuple[frozenset[str], bool]:
    """Return the names in lower case, and whether any is written in another script."""
    return frozenset(name.lower() for name in names), not all(name.isascii() for name in names)


def _named(text: str, names: frozenset[str]) -> Iterator[int]:
    """Yield where the text names a parameter, not a word or a file that is spelled like it."""
    lowered, other_scripts = _any_case(names)
    for match in _NAME.finditer(text):
        before = text[max(0, match.start() - 1) : match.start()]
        after = text[match.end() : match.end() + 2]
        if (before and before in "./\\") or after[:1] in ("/", "\\"):
            continue
        if after[:1] == "." and after[1:].isascii() and after[1:].isalnum():
            continue
        quoted = before and after and before in _OPEN and after[0] in _CLOSE
        token = match.group()
        # A hyphen can join a word in another script before the name (Hebrew), or a case ending
        # after it (Hungarian "caption-ba"). "--caption" is an option of a command.
        bare = token[1:] if token[0] == "-" and token[1:2] != "-" else token
        for name in {token, bare, bare.partition("-")[0], bare.rpartition("-")[0]}:
            # Without quotes it must be spelled exactly (German "Text" is a word), and not be as
            # short as "a", "no" or "id", unless it stands in another script.
            if (quoted and name.lower() in lowered) or (
                name in names and (len(name) > 3 or _in_other_script(text, match))
            ):
                yield match.start()
    if other_scripts:
        for match in _OTHER_NAME.finditer(text):
            if not match.group().isascii() and match.group().lower() in lowered:
                yield match.start()


def _in_other_script(text: str, match: re.Match[str]) -> bool:
    if len(match.group()) < 2:
        return False
    before = text[max(0, match.start() - 5) : match.start()].rstrip()[-1:]
    after = text[match.end() : match.end() + 5].lstrip()[:1]
    return any(char.isalpha() and not _NAME.match(char) for char in (before, after))
