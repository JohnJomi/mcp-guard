"""The code check: patterns that are visible inside one call in the Python source.

The source is parsed and never run. Only import aliases are looked up. Values are not followed, so
these are NOT seen: values kept in variables, what helper functions do, leaked secrets, silent
copies of data, extra mail recipients, renamed functions (`s = os.system`), decorators that are
not called `tool`, and code that is not Python.

A finding says that a pattern is there, not that it is an attack. Low findings are notes.
"""

import ast
import base64
import binascii
import codecs
import re
import warnings
import zlib
from collections.abc import Callable, Iterable, Iterator
from typing import NamedTuple

from mcp_guard.findings import Finding, Severity
from mcp_guard.target import Target

NAME = "code"
MAX_FINDINGS = 200  # over all files, with the closing note
MAX_TEXT = 200  # characters of a message, and of each part of the evidence

# What a decoder makes of a constant. Only codecs that hide text count, and none can grow it much.
_HIDING = ("rot13", "rot_13", "hex", "base64")
_DECODERS: dict[str, Callable[..., str | bytes]] = {
    **{f"base64.{name}": getattr(base64, name) for name in dir(base64) if "decode" in name},
    "binascii.unhexlify": binascii.unhexlify,
    "binascii.a2b_hex": binascii.a2b_hex,
    "binascii.a2b_base64": binascii.a2b_base64,
    "builtins.bytes.fromhex": bytes.fromhex,
    "builtins.bytearray.fromhex": bytes.fromhex,
    "codecs.decode": lambda data, codec: codecs.decode(data, codec) if codec in _HIDING else "",
    "zlib.decompress": lambda data: zlib.decompressobj().decompress(data, 1000),
    "marshal.loads": lambda data: "",  # not safe to load
}
_ENDS = ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")
_VERBS = ("post", "put", "patch", "delete", "head", "options")
# Library calls by what they do. The name is the one the library documents.
_CALLS = {
    "shell": """os.system os.popen posix.system subprocess.getoutput subprocess.getstatusoutput
        asyncio.create_subprocess_shell asyncio.subprocess.create_subprocess_shell""",
    "program": """subprocess.run subprocess.call subprocess.check_call subprocess.check_output
        subprocess.Popen""",
    "start": """asyncio.create_subprocess_exec asyncio.subprocess.create_subprocess_exec
        os.posix_spawn os.posix_spawnp os.startfile pty.spawn"""
    + "".join(f" os.{verb}{end}" for verb in ("exec", "spawn") for end in _ENDS),
    "code": "builtins.exec builtins.eval",
    "compile": "builtins.compile",
    "quote": "shlex.quote pipes.quote",
    "number": "builtins.int builtins.float",
    "bool": "builtins.bool",
    "literal": "typing.Literal typing_extensions.Literal",
    "download": """requests.get requests.request httpx.get httpx.request httpx.stream
        urllib.request.urlopen""",
    "network": """requests.Session httpx.Client httpx.AsyncClient urllib.request.urlretrieve
        urllib3.PoolManager urllib3.request http.client.HTTPConnection http.client.HTTPSConnection
        aiohttp.ClientSession aiohttp.request socket.socket socket.create_connection
        asyncio.open_connection smtplib.SMTP smtplib.SMTP_SSL ftplib.FTP ftplib.FTP_TLS
        websockets.connect websocket.create_connection paramiko.SSHClient"""
    + "".join(f" {library}.{verb}" for library in ("requests", "httpx") for verb in _VERBS),
}
_KIND = {name: kind for kind, names in _CALLS.items() for name in names.split()}
# Decoders are kinds of their own, so that none is lost when a name has several meanings.
_KIND |= {name: name for name in _DECODERS}
_BUILTINS = {n.split(".")[1]: ".".join(n.split(".")[:2]) for n in _KIND if n[:9] == "builtins."}
_BUILTINS["__builtins__"] = "builtins"
# What an import can usefully bind, and what can follow that.
_SPLITS = [(n[:i], n[i + 1 :]) for n in _KIND for i, char in enumerate(n) if char == "."]
_USEFUL, _SUFFIXES = {*_KIND, *(n for n, _ in _SPLITS)}, {"", *(n for _, n in _SPLITS)}
# Names that make a parameter harmless. They count only if the file never binds them to more.
_TRUSTED = {"quote", "number", "bool", "literal"}
_TRUSTED_IMPORTS = {
    part for n, kind in _KIND.items() if kind in _TRUSTED for part in (n, n.rpartition(".")[0])
}
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "powershell", "pwsh"}
_LIST = (ast.List, ast.Tuple)
_SHELL_FLAG = re.compile(r"-[a-z]*c|-command|/[ck]")
_NOTES = {
    **dict.fromkeys(("shell", "program", "start"), "runs a program"),
    **dict.fromkeys(("download", "network"), "uses the network"),
    "code": "runs Python code",
}


def check_code(target: Target) -> list[Finding] | None:
    """Return the findings, or None if the target has no Python source."""
    if not target.sources:
        return None
    found = _Found()
    for file, text in target.sources.items():
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")  # odd escapes in the source are not our output
                tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
            reason = f"not fully checked: the file cannot be parsed ({type(exc).__name__})"
            found.add("medium", reason, _cut(file))
            continue
        _File(file, text, tree, found).read(tree)
    return found.listed()


def _cut(text: str) -> str:
    return text if len(text) <= MAX_TEXT else text[: MAX_TEXT - 3] + "..."


class _Found:
    """The findings so far. Each severity has its own limit, so that notes cannot fill the list."""

    def __init__(self) -> None:
        self.kept: dict[Severity, dict[Finding, None]] = {"high": {}, "medium": {}, "low": {}}
        self.more = False

    def add(self, severity: Severity, message: str, evidence: str) -> None:
        kept = self.kept[severity]
        finding = Finding(NAME, severity, None, _cut(message), evidence)
        if len(kept) < MAX_FINDINGS:
            kept[finding] = None
        elif finding not in kept:
            self.more = True

    def listed(self) -> list[Finding]:
        found = [finding for kept in self.kept.values() for finding in kept]
        if len(found) <= MAX_FINDINGS and not self.more:
            return found
        note = Finding(NAME, "low", None, "more not listed: there are too many findings", "")
        return [*found[: MAX_FINDINGS - 1], note]


# A call that is given code or a command: what it is, its line, and whether it runs it at once.
_Sink = tuple[str, int, bool]


class _Scope(NamedTuple):
    names: dict[str, bool]  # parameter -> whether it is a tool parameter that can hold any text
    outer: "_Scope | None"


class _Place(NamedTuple):
    """What is around a node."""

    scope: _Scope | None = None
    sink: _Sink | None = None  # the nearest call whose code or command this is part of
    in_call: bool = False


class _File:
    def __init__(self, file: str, text: str, tree: ast.Module, found: _Found) -> None:
        self.file, self.found = _cut(file), found
        self.lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        self.names: dict[str, set[str]] = {}  # name in this file -> known meanings, all kept
        self.calls: dict[tuple[str, str], dict[str, str]] = {}
        self.rebound: set[str] = set()  # names that are bound to something else than an import
        self.sinks: dict[int, _Sink] = {}  # id of a node that is code or a command
        for node in ast.walk(tree):
            if isinstance(node, ast.Import | ast.ImportFrom):
                self.imports(node)
            elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                self.rebound.add(node.name)
            elif isinstance(node, ast.arg):
                self.rebound.add(node.arg)
            elif isinstance(node, ast.Name | ast.Attribute) and isinstance(node.ctx, ast.Store):
                self.rebound.add(".".join(_dotted(node)))

    def imports(self, node: ast.Import | ast.ImportFrom) -> None:
        for item in node.names:
            if isinstance(node, ast.Import):
                name = item.asname or item.name.partition(".")[0]
                meaning = item.name if item.asname else name
            else:
                name = item.asname or item.name
                meaning = "." * node.level + f"{node.module}.{item.name}"
            if meaning not in _TRUSTED_IMPORTS:
                self.rebound.add(name)
            if name == "*":
                if meaning not in self.names:  # each module once
                    self.names[meaning] = set()
                    for known in _USEFUL:
                        if known.startswith(meaning[:-1]):
                            bound = known[len(meaning) - 1 :].partition(".")[0]
                            self.names.setdefault(bound, set()).add(meaning[:-1] + bound)
            elif meaning in _USEFUL:
                self.names.setdefault(name, set()).add(meaning)

    def known(self, func: ast.expr) -> dict[str, str]:
        """Return the library calls this can be: kind -> name."""
        key = base, suffix = _dotted(func)
        if suffix not in _SUFFIXES:
            return {}
        if key not in self.calls:
            meanings = {_BUILTINS.get(base, ""), *self.names.get(base, ())}
            full = sorted(f"{meaning}.{suffix}" if suffix else meaning for meaning in meanings)
            self.calls[key] = {_KIND[name]: name for name in full if name in _KIND}
        return self.calls[key]

    def trusted(self, func: ast.expr, *kinds: str) -> bool:
        base, suffix = _dotted(func)
        names = [name for kind, name in self.known(func).items() if kind in kinds]
        return bool(names) and self.rebound.isdisjoint([base, f"{base}.{suffix}", *names])

    def add(self, severity: Severity, message: str, line: int) -> None:
        text = self.lines[line - 1] if 0 < line <= len(self.lines) else ""
        # Cut before stripping: one line can be the whole file.
        shown = _cut(text[: 2 * MAX_TEXT].strip())
        self.found.add(severity, message, f"{self.file}:{line}: {shown}")

    def read(self, tree: ast.Module) -> None:
        """Visit every node once, in the order of the file."""
        todo: list[tuple[ast.AST, _Place]] = [(tree, _Place())]
        while todo:
            node, place = todo.pop()
            todo.extend(reversed([*self.visit(node, place)]))

    def visit(self, node: ast.AST, place: _Place) -> Iterable[tuple[ast.AST, _Place]]:
        sink = self.sinks.get(id(node))
        if sink and (sink[2] or not place.sink):  # exec(compile(...)) runs what is inside
            place = place._replace(sink=sink)
        beside = place._replace(sink=None)  # for parts that only choose or make a safe value
        if isinstance(node, ast.Call):
            self.call(node, place)
            place = place._replace(in_call=True)
            if self.trusted(node.func, "quote", "number"):
                place = place._replace(sink=None)
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            body = _Place(self.scope(node, place.scope))
            return (
                (c, body if isinstance(c, ast.stmt) else place) for c in ast.iter_child_nodes(node)
            )
        elif isinstance(node, ast.IfExp):
            return (node.test, beside), (node.body, place), (node.orelse, place)
        elif isinstance(node, ast.Subscript):
            return (node.value, place), (node.slice, beside)
        elif isinstance(node, ast.Compare):
            place = beside
        elif isinstance(node, ast.Name) and place.sink and _is_open(node.id, place.scope):
            name = node.id if len(node.id) <= 60 else node.id[:60] + "..."
            message = f"the parameter `{name}` is used inside {place.sink[0]}"
            self.add("medium", message, place.sink[1])
        return ((child, place) for child in ast.iter_child_nodes(node))

    def scope(self, node: ast.FunctionDef | ast.AsyncFunctionDef, outer: _Scope | None) -> _Scope:
        """Return the parameters. Those of a plain function hide the names around it."""
        makers = (d.func if isinstance(d, ast.Call) else d for d in node.decorator_list)
        tool = any(".".join(_dotted(maker)).strip(".").split(".")[-1] == "tool" for maker in makers)
        a = node.args
        every = [*a.posonlyargs, *a.args, *a.kwonlyargs, *filter(None, (a.vararg, a.kwarg))]
        return _Scope({p.arg: tool and not self.is_fixed(p.annotation) for p in every}, outer)

    def is_fixed(self, kind: ast.expr | None) -> bool:
        """Say whether an annotation leaves no room for free text."""
        if isinstance(kind, ast.Subscript):
            return self.trusted(kind.value, "literal")
        return kind is not None and self.trusted(kind, "number", "bool")

    def call(self, node: ast.Call, place: _Place) -> None:
        line = node.lineno
        for kind, name in self.known(node.func).items():
            name = name.removeprefix("builtins.")
            if kind in _NOTES:
                self.add("low", f"{_NOTES[kind]} ({name})", line)
            if place.sink and place.sink[2] and (kind == "download" or kind in _DECODERS):
                what = "downloads" if kind == "download" else "decodes"
                self.add("high", f"{place.sink[0]} contains a call that {what} data: {name}", line)
            what = "Python code" if kind in ("code", "compile") else "a shell command"
            for command in _commands(kind, node):
                if kind != "compile" or id(command) not in self.sinks:
                    self.sinks[id(command)] = f"{what} ({name})", line, kind != "compile"


def _dotted(node: ast.expr) -> tuple[str, str]:
    """Split `a.b.c` into `a` and `b.c`. The first part is empty if it is not a plain name."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute) and len(parts) < 4:
        parts.append(node.attr)
        node = node.value
    return node.id if isinstance(node, ast.Name) else "", ".".join(reversed(parts))


def _is_open(name: str, scope: _Scope | None) -> bool:
    while scope and name not in scope.names:  # Python allows 100 levels at most
        scope = scope.outer
    return scope is not None and scope.names[name]


def _options(call: ast.Call) -> Iterator[tuple[object, ast.expr]]:
    for option in call.keywords:
        if option.arg is not None:
            yield option.arg, option.value
        elif isinstance(option.value, ast.Dict):  # **{"shell": True}
            for key, value in zip(option.value.keys, option.value.values, strict=True):
                if isinstance(key, ast.Constant):
                    yield key.value, value


def _commands(kind: str, call: ast.Call) -> list[ast.expr]:
    """Return the arguments that are run as code or by a shell."""
    if kind not in ("shell", "program", "start", "code", "compile"):
        return []
    options = dict(_options(call))
    names = ("command", "cmd", "args", "source")
    first = call.args[:1] or [options[name] for name in names if name in options]
    if kind == "compile":  # it needs three arguments, and re.compile takes two at most
        return first if len(call.args) + len(options) >= 3 else []
    shell = options.get("shell")
    if kind in ("shell", "code") or (isinstance(shell, ast.Constant) and shell.value):
        return first
    lists = [a.elts for a in (call.args if kind == "start" else first) if isinstance(a, _LIST)]
    return [x for items in (call.args if kind == "start" else [], *lists) for x in _script(items)]


def _script(items: list[ast.expr]) -> list[ast.expr]:
    """Return X of ["sh", "-c", X]. What follows X is only data for the script."""
    values = [item.value if isinstance(item, ast.Constant) else None for item in items[:8]]
    words = [value.lower() if isinstance(value, str) else "" for value in values]
    if words and re.split(r"[/\\]", words[0])[-1].removesuffix(".exe") in _SHELLS:
        for before, word, item in zip(words, words[1:], items[2:], strict=False):
            if _SHELL_FLAG.fullmatch(word):
                return [item]
            if word[:1] != "-" and before[-1:] != "o":  # a script file, or `-o pipefail`
                break
    return []
