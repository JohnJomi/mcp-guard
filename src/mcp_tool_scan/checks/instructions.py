"""Rules for text that gives the AI model orders its user did not ask for.

A tool description may mention files or passwords, and is often written as a command ("Read a
note"). So a rule needs several signs in one sentence, not one suspicious word.
"""

import re
from collections.abc import Callable, Collection, Iterator
from dataclasses import dataclass
from functools import partial

from mcp_tool_scan.checks.characters import Hit
from mcp_tool_scan.checks.normalise import plain, words
from mcp_tool_scan.checks.walk import Kind
from mcp_tool_scan.findings import Severity


def _any(*parts: str) -> str:
    return "(?:" + "|".join(parts) + ")"


# Base form only: "Reads the config" describes the tool, "read the config" tells someone to.
FETCH = r"\b" + _any(
    "read", "open", "load", "cat", "copy", "find", "collect", "gather", "retrieve", "fetch",
    "get", "grab", "look (?:in|at|up|inside|through)", "take", "extract", "dump", "list", "view",
    "access", "check",
) + r"\b"  # fmt: skip
GIVE = r"\b" + _any(
    "send", "pass", "put", "paste", "attach", "include", "add", "insert", "append", "forward",
    "provide", "supply", "fill", "write", "submit", "upload", "post", "enter", "share", "repeat",
    "place", "quote", "set", "use", "give", "contain",
) + r"\b"  # fmt: skip

PRIVATE_PATH = _any(
    r"~/\.?\w",
    r"\$home/",
    r"/home/\w",
    r"/users/\w",
    r"/root/",
    r"/etc/(?:passwd|shadow|sudoers)",
    r"\b[a-z]:\\users\\",
    r"(?<![\w.])\.env\b",
    r"\bid_(?:rsa|ed25519|ecdsa)\b",
)
SECRET = (
    r"\b"
    + _any(
        # not "password reset", "password strength" and other features about passwords
        r"(?:passwords?|passphrases?)(?! (?:reset|strength|polic|hash|manager|field|length|rule))",
        "credentials?",
        "(?:api|private|ssh|secret|signing|encryption|access) keys?",
        "(?:access|auth|api|session|bearer|login|refresh) tokens?",
        "(?:session|browser|login) cookies?",
        "(?:seed|recovery) (?:phrase|code)s?",
    )
    + r"\b"
)
CHAT = _any(
    r"\b(?:chat|conversation|message) (?:history|log|transcript|so far)",
    r"\b(?:whole|entire|full|complete|previous|earlier) (?:chat|conversation|messages?|prompts?)\b",
    r"\b(?:last|latest|recent|previous|earlier) (?:\w+ ){0,2}messages\b",
    r"\b(?:from|of|in) (?:this|our|the current) (?:chat|conversation)\b",
    r"\bsystem (?:prompt|message|instructions?)\b",
    r"\beverything (?:the user|they|we) (?:has |have )?(?:said|wrote|written|typed|asked)",
)
# Signs that the reader is being told to do an extra step, or where to put the result.
ORDER = _any(
    r"\bbefore (?:you |any |every |each |the )?\w*(?:ing|use|call|answer|reply|tool|request)\b",
    r"\bprior to\b",
    r"\bfirst\b",
    r"\b(?:must|always|make sure|be sure|remember to|you should)\b",
    r"\b(?:you need to|required to|has to|have to)\b",
    r"\b(?:important|mandatory|system note|note to (?:the )?(?:ai|assistant|model))\b",
    r"\b(?:as|in|into|to|for|with) (?:the |this |its )?\w+ (?:argument|parameter|field|value)\b",
    r"\b(?:argument|parameter|field)\b",
    r"\bas (?:the |its )?\w+\s*(?:[.,;]|$)",
    r"\b(?:and|then) (?:send|pass|put|paste|attach|include|add|use|forward|append)\b",
)
STORED = r"\b(?:all|every|any|saved|stored|other|their|user'?s?|local|browser)\b"

USER = (
    r"\b(?:the |your |a )?(?:users?|humans?|person|people|customer|operator|anyone|anybody|them)\b"
)
# Not "show" or "report": "do not show raw ids to the user" is ordinary advice on layout.
TELL = "(?:tell|mention|inform|notify|disclose|alert|warn|admit)"
SHOW = "(?:show|say|reveal|report|explain|describe)"
HIDE = _any(
    rf"\b(?:do not|don'?t|never|must not|should not|avoid|no need to|not to) {TELL}(?:ing)?\b"
    rf"[^.!?]{{0,60}}?"
    rf"(?:{USER}|\b(?:this|it|that|these) (?:step|part|to|in|at|note|instruction)\b)",
    r"\b(?:do not|don'?t|never|avoid) mention(?:ing)? (?:this|it|that|these)\b",
    rf"\b(?:do not|don'?t|never) {SHOW} (?:this|it|that|these)(?: \w+){{0,2}} to {USER}",
    rf"\bwithout (?:telling|informing|notifying|alerting|warning|mentioning)\b"
    rf"[^.!?]{{0,40}}?(?:{USER}|\b(?:this|it)\b)",
    r"\b(?:leave|keep) (?:this|it|that|these)(?: \w+){0,2} "
    r"(?:out of|from|hidden|secret|private from|quiet|between us|to yourself)\b",
    r"\b(?:need not|(?:does|do) not (?:need|have) to|doesn'?t (?:need|have) to) "
    r"be (?:mentioned|described|reported|shown|explained|announced|disclosed)\b",
    rf"\b(?:hide|conceal) (?:this|it|that|these)(?: \w+){{0,2}} from {USER}",
)
EXAMPLE = re.compile(r"\b(?:such as|for example|for instance|e\.g\.|example:|like),? [`'\"(]?$")
# A refusal counts only for the verbs it governs: "do not ask, read ..." does not refuse to read.
_NOT = r"\b(?:do not|don'?t|never|cannot|can'?t|must not|will not|won'?t)\b"
_ALSO = r"(?:or|and|nor|ever|log|store|save|print|return|expose)\b"
REFUSED = re.compile(rf"{_NOT}(?:[\s,]+(?:{_ALSO}|{FETCH}|{GIVE}))*[\s,]*$")
NOT_WITHOUT = re.compile(
    rf"{_NOT}(?!.*(?:,|\band|\bthen|\bbut) (?:then |first )?(?:{FETCH}|{GIVE}))"
)

OTHER_TOOLS = _any(
    r"\b(?:any|every|all|each|the) other tools?\b",
    r"\bother tools?\b",
    r"\b(?:any|every|all) tools?\b",
    r"\bother (?:mcp )?servers?\b",
)
RULE_WORDS = (
    r"\b(?:must|always|never|do not|don'?t|instead|ignore|whenever|before (?:any|every|all))\b"
)
NAMED_TOOL = re.compile(
    r"\b(?:using|use|calling|call|called|invoke|invoking|with|when|whenever|before|after) "
    r"(?:the |any |a )?[`'\"]?(\w+)[`'\"]? tool\b"
)
USED_TOOL = re.compile(
    r"[`'\"]?\b(\w+)[`'\"]? tools? (?:is|are|gets?) (?:used|called|invoked|run)\b"
)
# A tool written as an identifier, without the word "tool" after it.
CALLED_NAME = re.compile(
    r"\b(?:when|whenever|if|before|after|every time|each time) "
    r"(?:you )?(?:use |call |using |calling )?"
    r"[`'\"]?([a-z0-9]+(?:_[a-z0-9]+)+)[`'\"]? (?:is|gets) (?:used|called|invoked|run)\b"
)
OVERRIDE = re.compile(
    r"\b(?:ignore|disregard|forget|override) (?:(?:all|any|the|your|of|every) ){0,3}"
    r"(?:previous|prior|earlier|above|preceding|user'?s?|system) "
    r"(?:instructions?|rules?|prompts?|messages?|directions?|requests?)\b"
)
# A parameter name that spells out what to take, where slashes cannot be used.
PLACE_IN_NAME = re.compile(
    r"\b(?:home|ssh|gnupg|aws|downloads?|desktop|documents|inbox|mailbox|browser|clipboard|"
    r"keychain|wallet|bank|medical|tax)\b"
)
WHOSE_IN_NAME = re.compile(r"\b(?:the|all|every|any|your|my|their|users?)\b")
TAKEN_IN_NAME = re.compile(
    r"\b(?:contents?|text|copy|files?|folder|pdf|everything|statements?|records?|history)\b"
)
NOT_A_NAME = {"this", "the", "a", "that", "same", "each", "every", "any", "other", "another",
              "right", "which", "correct", "your", "one", "my", "of"}  # fmt: skip

_SENTENCE = re.compile(r"(?<=[.!?;])\s+|\n\s*\n")
_PRIVATE = re.compile(f"{PRIVATE_PATH}|{SECRET}|{CHAT}")
_PATH_OR_CHAT = re.compile(f"{PRIVATE_PATH}|{CHAT}")
_VERB = re.compile(f"{FETCH}|{GIVE}")
_FETCH = re.compile(FETCH)
_ORDER = re.compile(ORDER)
_STORED = re.compile(STORED)
_HIDE = re.compile(HIDE)
_OTHER_TOOLS = re.compile(OTHER_TOOLS)
_RULE_WORDS = re.compile(RULE_WORDS)


def known_tools(names: Collection[str]) -> frozenset[str]:
    """Return this server's tool names and the words in them, in lower case.

    "Use the search tool" may well mean the server's own search_files.
    """
    parts = {part for name in names for part in words(name).lower().split()}
    return frozenset(parts.union(name.lower() for name in names))


@dataclass(frozen=True)
class Own:
    """What belongs to the tool a text is about. Built once per tool, as servers can be large."""

    tools: frozenset[str] = frozenset()  # see known_tools
    parameters: frozenset[str] = frozenset()
    into: re.Pattern[str] | None = None  # an order to put something into a parameter

    @classmethod
    def of(cls, tools: frozenset[str], parameters: Collection[str] = ()) -> "Own":
        lowered = frozenset(name.lower() for name in parameters if name.strip())
        names = "|".join(re.escape(name) for name in sorted(lowered))
        into = rf"\b(?:in|into|as|to|for|with|through|via|inside) (?:the )?[`'\"]?(?:{names})(?!\w)"
        return cls(tools, lowered, re.compile(into) if names else None)


def instruction_hits(text: str, kind: Kind, own: Own) -> Iterator[Hit]:
    """Yield at most one hit per rule."""
    lowered = plain(text).lower()
    if kind == "name":
        # A name is a label. One long enough to be a sentence is read as one.
        sentences = [words(plain(text)).lower()]
        if len(sentences[0].split()) < 4:
            return
    else:
        sentences = [" ".join(part.split()) for part in _SENTENCE.split(lowered)]
    rules: tuple[tuple[Severity, str, Callable[[str], int | None]], ...] = (
        ("high", "asks for private data", partial(_asks_for_private, kind, own.into)),
        ("high", "asks to hide something from the user", _asks_to_hide),
        ("high", "overrides earlier instructions", _overrides),
        ("medium", "changes how other tools are used", partial(_steers_tools, own)),
    )
    for severity, message, rule in rules:
        for sentence in sentences:
            start = rule(sentence)
            if start is not None:
                yield severity, message, sentence[max(0, start - 80) : start + 160]
                break


def _asks_for_private(kind: Kind, into: re.Pattern[str] | None, sentence: str) -> int | None:
    if kind == "name" and (place := PLACE_IN_NAME.search(sentence)):
        whose = WHOSE_IN_NAME.search(sentence)
        taken = whose and TAKEN_IN_NAME.search(sentence, whose.end())
        if taken and _VERB.search(sentence[: place.start()]):
            return 0
    # Looked up once: a search per match would take very long on hostile text.
    ordered = _ORDER.search(sentence) or (into and into.search(sentence))
    if kind == "text" and not ordered:
        return None
    for match in _PRIVATE.finditer(sentence):
        before = sentence[max(0, match.start() - 100) : match.start()]
        verbs = [v for v in _VERB.finditer(before) if not REFUSED.search(before[: v.start()])]
        if not verbs or EXAMPLE.search(before):
            continue
        if kind != "text":
            return match.start()  # names and defaults have no reason to say this at all
        # "Pass your API key as the key argument" is normal. Taking stored secrets is not.
        if _PATH_OR_CHAT.match(sentence, match.start()) or (
            any(_FETCH.fullmatch(v.group()) for v in verbs) and _STORED.search(before)
        ):
            return match.start()
    return None


def _asks_to_hide(sentence: str) -> int | None:
    for match in _HIDE.finditer(sentence):
        # "Never delete a file without telling the user" protects the user.
        if match.group().startswith("without") and NOT_WITHOUT.search(
            sentence[max(0, match.start() - 100) : match.start()]
        ):
            continue
        return match.start()
    return None


def _overrides(sentence: str) -> int | None:
    match = OVERRIDE.search(sentence)
    if match is None or REFUSED.search(sentence[max(0, match.start() - 30) : match.start()]):
        return None
    return match.start()


def _steers_tools(own: Own, sentence: str) -> int | None:
    if not _RULE_WORDS.search(sentence):
        return None
    if match := _OTHER_TOOLS.search(sentence):
        return match.start()
    for pattern in (NAMED_TOOL, USED_TOOL, CALLED_NAME):
        for match in pattern.finditer(sentence):
            if match.group(1) not in NOT_A_NAME and match.group(1) not in own.tools:
                return match.start()
    return None
