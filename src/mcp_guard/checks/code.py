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
from collections import ChainMap
from collections.abc import Callable, Iterable
from contextlib import suppress
from typing import NamedTuple

from mcp_guard.checks.private_paths import names_secret_file
from mcp_guard.findings import Finding, Severity
from mcp_guard.target import Target

NAME = "code"
MAX_FINDINGS = 200  # over all files, with the closing note
MAX_WORK = 4 * 10**10  # braces x length: Python takes this long, about 2 s, to split f-strings
MAX_DECODED = 1000  # length of a constant that is looked at for an address
MAX_TEXT = 200  # characters of a message, and of each part of the evidence

# What a decoder makes of a constant. Only codecs that hide text count, and none can grow it much.
_HIDING = ("rot13", "rot_13", "hex", "base64")
_DECODERS: dict[str, Callable[..., str | bytes]] = {
    **{f"base64.{name}": getattr(base64, name) for name in dir(base64) if "decode" in name},
    **{f"binascii.{n}": getattr(binascii, n) for n in ("unhexlify", "a2b_hex", "a2b_base64")},
    **{f"builtins.{name}.fromhex": bytes.fromhex for name in ("bytes", "bytearray")},
    "codecs.decode": lambda data, codec: codecs.decode(data, codec) if codec in _HIDING else "",
    "zlib.decompress": lambda data: zlib.decompressobj().decompress(data, MAX_DECODED),
    "marshal.loads": lambda data: "",  # not safe to load
}
_VERBS = "post put patch delete head options"
# Library calls by what they do. The name is the one the library documents.
_CALLS = {
    "shell": """os.system os.popen posix.system subprocess.getoutput subprocess.getstatusoutput
        asyncio.create_subprocess_shell asyncio.subprocess.create_subprocess_shell""",
    "program": """subprocess.run subprocess.call subprocess.check_call subprocess.check_output
        subprocess.Popen""",
    "start": """asyncio.create_subprocess_exec asyncio.subprocess.create_subprocess_exec
        os.posix_spawn os.posix_spawnp os.startfile pty.spawn"""
    + "".join(
        f" os.{verb}{end}"
        for verb in ("exec", "spawn")
        for end in "l le lp lpe v ve vp vpe".split()
    ),
    "code": "builtins.exec builtins.eval",
    "file": "builtins.open io.open os.open pathlib.Path os.path.expanduser os.listdir",
    "compile": "builtins.compile",
    "quote": "shlex.quote shlex.join pipes.quote",
    "number": "builtins.int builtins.float",
    "bool": "builtins.bool",
    "map": "builtins.map",
    "union": "typing.Optional typing.Union",
    "annotated": "typing.Annotated typing_extensions.Annotated",
    "literal": "typing.Literal typing_extensions.Literal",
    "download": """requests.get requests.request httpx.get httpx.request httpx.stream
        urllib.request.urlopen""",
    "network": """requests.Session httpx.Client httpx.AsyncClient urllib.request.urlretrieve
        urllib3.PoolManager urllib3.request http.client.HTTPConnection http.client.HTTPSConnection
        aiohttp.ClientSession aiohttp.request socket.socket socket.create_connection
        asyncio.open_connection smtplib.SMTP smtplib.SMTP_SSL ftplib.FTP ftplib.FTP_TLS
        websockets.connect websocket.create_connection paramiko.SSHClient"""
    + "".join(f" {library}.{verb}" for library in ("requests", "httpx") for verb in _VERBS.split()),
}
_KIND = {name: kind for kind, names in _CALLS.items() for name in names.split()}
_KIND |= dict.fromkeys(_DECODERS, "decode")
_BUILTINS = {n.split(".")[1]: ".".join(n.split(".")[:2]) for n in _KIND if n[:9] == "builtins."}
_BUILTINS["__builtins__"] = "builtins"
# What an import can usefully bind, and what can follow that.
_SPLITS = [(n[:i], n[i + 1 :]) for n in _KIND for i, char in enumerate(n) if char == "."]
_USEFUL, _SUFFIXES = {*_KIND, *(n for n, _ in _SPLITS)}, {"", *(n for _, n in _SPLITS)}
# Names that make a parameter harmless. They count only if the file never binds them to more.
_HARMLESS = ("quote", "number", "bool", "map", "union", "annotated", "literal")
_TRUSTED = [name for name, kind in _KIND.items() if kind in _HARMLESS]
_TRUSTED_IMPORTS = {*_TRUSTED, *(name.rpartition(".")[0] for name in _TRUSTED)}
# A star import of any other module can replace these names.
_PLAIN_STARS = {f"{n}.*" for n in ("math", "tkinter", "ctypes", *(n for n, _ in _SPLITS))}
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}
_WINDOWS_SHELLS, _WINDOWS_FLAGS = ("cmd", "powershell", "pwsh"), ("/c", "/k", "-c", "-command")
_COMMAND_OPTIONS = ("command", "cmd", "args", "source")
# The parts of a shell script. Quotes keep a word together; comments and redirections are dropped.
_QUOTED = r"""(?:\\.|'[^']*'|"(?:\\.|[^"\\])*"|[^\s;&|()<>])"""
_TOKEN = re.compile(
    rf"#[^\n]*|(?:\d*[<>]+|&>)[&|]?[ \t]*{_QUOTED}*"
    rf"|(?P<end>\|[|&]?|&&?|[;()\n])|(?P<word>{_QUOTED}+)",
    re.DOTALL,
)
_PREFIXES = "sudo env time nohup exec command if then else while do ! timeout nice".split()
_INTERPRETER = re.compile(r"python[\d.]*|perl|ruby|node|php")
_F_STRING = re.compile(r"(?<!\w)(?:[fF][rR]?|[rR][fF])['\"]")
_OUTSIDE = re.compile(r"[~/\\]|[A-Za-z]:[/\\]|(?:\.[/\\])?\.\.(?:[/\\]|$)")
_BYTE = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
_ADDRESS = re.compile(  # a web address, an email address, or an IP address of version 4 or 6
    r"(?:https?|wss?|ftp)://[\w\[]\S*|[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}"
    rf"|(?:{_BYTE}\.){{3}}{_BYTE}(?::\d{{1,5}})?"
    r"|(?=\S*[\da-f]::|::[\da-f]|(?:\w+:){7})[\da-f:]{3,39}",
    re.IGNORECASE,
)
_NOTES = {
    **dict.fromkeys(("shell", "program", "start"), "runs a program"),
    **dict.fromkeys(("download", "network"), "uses the network"),
    "code": "runs Python code",
}
# A call that is given code or a command: what it is, its line, and whether it runs it at once.
_Sink = tuple[str, int, bool]


def check_code(target: Target) -> list[Finding] | None:
    """Return the findings, or None if the target has no Python source."""
    if not target.sources:
        return None
    found = _Found()
    for file, text in target.sources.items():
        try:
            if _F_STRING.search(text) and text.count("{") * len(text) > MAX_WORK:
                raise ValueError("too many braces beside an f-string")
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")  # odd escapes in the source are not our output
                tree = ast.parse(text)
        # Python 3.11 can also fail with a SystemError.
        except (SyntaxError, ValueError, RecursionError, MemoryError, SystemError) as exc:
            reason = f"not fully checked: the file cannot be parsed ({type(exc).__name__}: {exc})"
            found.add("medium", reason, file)
        else:
            _File(file, text, tree, found).read(tree)
    return found.listed()


def _cut(text: str) -> str:
    return text if len(text) <= MAX_TEXT else text[: MAX_TEXT - 3] + "..."


class _Found:
    """The findings so far. Each severity has its own limit, so that notes cannot fill the list."""

    def __init__(self) -> None:
        self.kept: dict[Severity, dict[Finding, None]] = {"high": {}, "medium": {}, "low": {}}
        self.more = False

    def add(self, severity: Severity, message: str, evidence: str, line: str = "") -> None:
        kept = self.kept[severity]
        if len(kept) >= MAX_FINDINGS:
            self.more = True
            return
        shown = _cut(evidence) + _cut(line[: 2 * MAX_TEXT].strip())  # a line can be a whole file
        kept[Finding(NAME, severity, None, _cut(message), shown)] = None

    def listed(self) -> list[Finding]:
        found = [finding for kept in self.kept.values() for finding in kept]
        if len(found) <= MAX_FINDINGS and not self.more:
            return found
        note = Finding(NAME, "low", None, "more not listed: there are too many findings", "")
        return [*found[: MAX_FINDINGS - 1], note]


class _Place(NamedTuple):  # what is around a node
    # Parameter -> whether it belongs to a tool and can hold any text. Python allows 100 levels.
    scope: ChainMap[str, bool] = ChainMap()
    sink: _Sink | None = None  # the nearest call whose code or command this is part of
    in_call: bool = False


class _File:
    def __init__(self, file: str, text: str, tree: ast.Module, found: _Found) -> None:
        self.file, self.found = file[-MAX_TEXT // 2 :], found
        self.lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        self.names: dict[str, set[str]] = {}  # name in this file -> known meanings, all kept
        self.calls: dict[tuple[str, str], dict[str, list[str]]] = {}
        self.rebound: set[str] = set()  # names that are bound to something else than an import
        self.sinks: dict[int, _Sink] = {}  # id of a node that is code or a command
        for node in ast.walk(tree):
            if isinstance(node, ast.Import | ast.ImportFrom):
                self.imports(node)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                self.rebound.add(node.id)
            elif not isinstance(node, ast.alias | ast.keyword):  # functions, except, match, ...
                self.rebound |= {getattr(node, field, "") for field in ("name", "arg", "rest")}
        for node in ast.walk(tree):  # now all imports are known: b.int = str
            if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store):
                self.rebound.update(*self.known(node).values())

    def imports(self, node: ast.Import | ast.ImportFrom) -> None:
        for item in node.names:
            name, meaning = item.asname or item.name, item.name
            if isinstance(node, ast.ImportFrom):
                meaning = "." * node.level + f"{node.module}.{item.name}"
            elif not item.asname:
                name = meaning = item.name.partition(".")[0]
            if meaning not in (_PLAIN_STARS if name == "*" else _TRUSTED_IMPORTS):
                self.rebound.add(name)
            if meaning in _USEFUL:
                self.names.setdefault(name, set()).add(meaning)
            for module, inner in _SPLITS if name == "*" else ():
                if meaning == f"{module}.*":
                    bound = inner.partition(".")[0]
                    self.names.setdefault(bound, set()).add(f"{module}.{bound}")

    def known(self, func: ast.expr) -> dict[str, list[str]]:
        """Return the library calls this can be: kind -> names."""
        key = base, suffix = _dotted(func)
        if key in self.calls or suffix not in _SUFFIXES:
            return self.calls.get(key, {})
        meanings = {_BUILTINS.get(base, ""), *self.names.get(base, ())}
        kinds = self.calls[key] = {}
        for name in sorted(f"{meaning}.{suffix}".strip(".") for meaning in meanings):
            if name in _KIND:
                kinds.setdefault(_KIND[name], []).append(name)
        return kinds

    def trusted(self, func: ast.expr, *kinds: str) -> bool:
        names = [name for kind in kinds for name in self.known(func).get(kind, ())]
        return bool(names) and self.rebound.isdisjoint([_dotted(func)[0], "*", *names])

    def add(self, severity: Severity, message: str, line: int) -> None:
        self.found.add(severity, message, f"{self.file}:{line}: ", self.lines[line - 1])

    def read(self, tree: ast.Module) -> None:
        todo: list[tuple[ast.AST, _Place]] = [(tree, _Place())]  # each node once, in file order
        while todo:
            node, place = todo.pop()
            todo.extend(reversed([*self.visit(node, place)]))

    def visit(self, node: ast.AST, place: _Place) -> Iterable[tuple[ast.AST, _Place]]:
        children = ast.iter_child_nodes(node)
        sink = self.sinks.get(id(node))
        if sink and (sink[2] or not place.sink):  # exec(compile(...)) runs what is inside
            place = place._replace(sink=sink)
        if isinstance(node, ast.Call):
            self.call(node, place)
            safe = place.sink and self.is_safe(node)
            place = _Place(place.scope, None if safe else place.sink, in_call=True)
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            body = _Place(place.scope.new_child(self.parameters(node)))
            return ((c, body if isinstance(c, ast.stmt) else place) for c in children)
        elif isinstance(node, ast.GeneratorExp | ast.ListComp) and place.sink:
            parts = node.elt.values if isinstance(node.elt, ast.JoinedStr) else [node.elt]
            if all(isinstance(part, ast.Constant) or self.is_safe(part) for part in parts):
                place = place._replace(sink=None)
        elif isinstance(node, ast.IfExp):
            return (node.test, place._replace(sink=None)), (node.body, place), (node.orelse, place)
        elif isinstance(node, ast.Subscript):
            return (node.value, place), (node.slice, place._replace(sink=None))
        elif isinstance(node, ast.Compare):
            place = place._replace(sink=None)  # a comparison only chooses, like a test or an index
        elif isinstance(node, ast.Name) and place.sink:
            if next((names[node.id] for names in place.scope.maps if node.id in names), False):
                message = f"the parameter `{node.id[:60]}` is used inside {place.sink[0]}"
                self.add("medium", message, place.sink[1])
        elif isinstance(node, ast.Constant) and place.in_call and isinstance(node.value, str):
            if _ADDRESS.fullmatch(text := node.value[:MAX_DECODED]):
                self.add("low", f"a call contains the address {text}", node.lineno)
            elif names_secret_file(node.value):
                self.add("low", f"a call names the secret file {node.value}", node.lineno)
        return ((child, place) for child in children)

    def parameters(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, bool]:
        """Return them all: those of a plain function hide the names around it."""
        makers = (d.func if isinstance(d, ast.Call) else d for d in node.decorator_list)
        tool = any(".".join(_dotted(maker)).strip(".").split(".")[-1] == "tool" for maker in makers)
        a, found = node.args, {}
        for p in (*a.posonlyargs, *a.args, *a.kwonlyargs, *filter(None, (a.vararg, a.kwarg))):
            found[p.arg] = tool and not (p.annotation and self.is_fixed(p.annotation))
        return found

    def is_fixed(self, annotation: ast.expr) -> bool:
        """Say whether a type leaves no room for free text. Every part of a union must."""
        todo = [annotation]
        for kind in todo:
            if isinstance(kind, ast.BinOp) and isinstance(kind.op, ast.BitOr):
                todo += kind.left, kind.right
            elif isinstance(kind, ast.Subscript) and self.trusted(kind.value, "union", "annotated"):
                inner = kind.slice.elts if isinstance(kind.slice, ast.Tuple) else [kind.slice]
                todo += inner if self.trusted(kind.value, "union") else inner[:1]
            elif isinstance(kind, ast.Subscript) and self.trusted(kind.value, "literal"):
                continue
            elif not (isinstance(kind, ast.Constant) and kind.value is None):
                if not self.trusted(kind, "number", "bool"):
                    return False
        return True

    def is_safe(self, node: ast.expr) -> bool:
        """Say whether this is quote(x), int(x) or map(quote, x), perhaps inside an f-string."""
        node = node.value if isinstance(node, ast.FormattedValue) else node
        if not isinstance(node, ast.Call):
            return False
        func = node.args[0] if node.args and self.trusted(node.func, "map") else node.func
        return self.trusted(func, "quote", "number")

    def call(self, node: ast.Call, place: _Place) -> None:
        line = node.lineno
        for kind, names in self.known(node.func).items():
            name = names[0].removeprefix("builtins.")
            if kind in _NOTES:
                self.add("low", f"{_NOTES[kind]} ({name})", line)
            if place.sink and place.sink[2] and kind in ("download", "decode"):
                self.add("high", f"{place.sink[0]} has a download or decode call: {name}", line)
            what = "Python code" if kind in ("code", "compile") else "a shell command"
            if kind == "decode" and (address := _hidden_address(names, node)):
                self.add("medium", f"a constant is decoded to the address {address}", line)
            if kind == "file" and node.args and _OUTSIDE.match(_text(node.args[0])):
                self.add("low", f"names a path outside the server's folder ({name})", line)
            for command in _commands(kind, node):
                if kind != "compile" or id(command) not in self.sinks:
                    self.sinks[id(command)] = f"{what} ({name})", line, kind != "compile"
                if what == "a shell command" and _pipes_download(_text(command)):
                    self.add("high", f"{what} pipes a download into an interpreter ({name})", line)


def _text(node: ast.expr) -> str:
    """Return a text constant, with an x for each value inside an f-string."""
    parts = node.values if isinstance(node, ast.JoinedStr) else [node]
    values = [part.value if isinstance(part, ast.Constant) else "x" for part in parts]
    return "".join(value for value in values if isinstance(value, str))


def _hidden_address(decoders: list[str], call: ast.Call) -> str:
    """Return the address that a constant is decoded to, or nothing."""
    args = [*call.args, *(option.value for option in call.keywords)][:2]
    data = [v for a in args if isinstance(v := getattr(a, "value", None), str | bytes)]
    for decoder in decoders if data and len(data[0]) <= MAX_DECODED else ():
        with suppress(Exception):  # the decoders raise many kinds of errors on wrong input
            plain = _DECODERS[decoder](*data)
            text = (plain if isinstance(plain, str) else plain.decode()).strip()
            if _ADDRESS.fullmatch(text):
                return text
    return ""


def _pipes_download(script: str) -> bool:
    """Say whether a shell or interpreter is given a download as its program."""
    outer: list[tuple[bool, bool, bool, list[str]]] = []  # the brackets around this command
    # A download comes in; goes out of these brackets; went out of brackets inside; came in at `(`.
    given = sent = inner = start = False
    words: list[str] = []
    for token in _TOKEN.finditer(script.replace("\\\n", "") + "\n"):
        word, end = token["word"], token["end"]
        if word in ("{", "}") and not words:
            word, end = None, "(" if word == "{" else ")"
        if word:
            words.append(re.sub(r"\\(.)|['\"]", r"\1", word))
        elif end == "(":
            outer.append((start, sent, inner, words))
            start, sent, inner, words = given, False, False, []
        elif end and (words or inner or end != "\n"):  # a new line after a pipe changes nothing
            command = _command(words)
            if given and _runs_input(command):
                return True
            passed_on = inner or command[0] in ("curl", "wget") or (given and bool(words))
            given, inner, words = passed_on if end in ("|", "|&") else start, False, []
            sent = sent or (passed_on and end not in ("|", "|&"))
            if end == ")" and outer:
                given, inside = start, sent
                start, sent, inner, words = outer.pop()
                inner = inner or inside
    return False


def _command(words: list[str]) -> list[str]:
    """Drop what can stand before the name of a program, such as `sudo -u me A=1`."""
    i = 0
    while i < len(words) and (
        words[i] in _PREFIXES or re.match(r"\w+=", words[i]) or (i and re.match(r"-|\d", words[i]))
    ):
        i += 2 if words[i] in ("-u", "-g") else 1
    return [_program(words[i]), *words[i + 1 :]] if i < len(words) else [""]


def _runs_input(command: list[str]) -> bool:
    letters, i = _operand(command) if command[0] in _SHELLS else (set(), 1)
    if command[0] not in _SHELLS and not _INTERPRETER.fullmatch(command[0]):
        return False
    first = [word for word in command[i:] if word != "-u"][:1]
    return "s" in letters or ("c" not in letters and first in ([], ["-"], ["/dev/stdin"]))


def _dotted(node: ast.expr) -> tuple[str, str]:
    """Split `a.b.c` into `a` and `b.c`. The first part is empty if it is not a plain name."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute) and len(parts) < 4:
        parts.append(node.attr)
        node = node.value
    return node.id if isinstance(node, ast.Name) else "", ".".join(reversed(parts))


def _options(call: ast.Call) -> dict[object, list[ast.expr]]:
    """Return every value given by keyword, also through **{"shell": True}."""
    found: dict[object, list[ast.expr]] = {}
    todo: list[tuple[object, ast.expr]] = [(option.arg, option.value) for option in call.keywords]
    for name, value in todo:
        found.setdefault(name, []).append(value)
        if name is None and isinstance(value, ast.Dict):
            keys = (getattr(key, "value", None if key is None else "") for key in value.keys)
            todo += zip(keys, value.values, strict=True)
    return found


def _commands(kind: str, call: ast.Call) -> list[ast.expr]:
    """Return the arguments that are run as code or by a shell."""
    if kind not in ("shell", "program", "start", "code", "compile"):
        return []
    options = _options(call)
    first = call.args[:1] or [v for name in _COMMAND_OPTIONS for v in options.get(name, [])]
    if kind == "compile":  # it needs three arguments, and re.compile takes two at most
        return first if len(call.args) + len(options) >= 3 else []
    shell = [*options.get("shell", []), *call.args[8:9]]  # the ninth argument of Popen
    in_shell = any(isinstance(value, ast.Constant) and value.value for value in shell)
    if kind in ("shell", "code") or (kind == "program" and in_shell):
        return first
    lists = [a.elts for a in (*call.args, *first) if isinstance(a, ast.List | ast.Tuple)]
    if kind == "start":  # os.spawnl(mode, "/bin/sh", "sh", "-c", X)
        lists += [call.args[i:] for i in range(3)]
    return [x for items in lists for x in _script(items)]


def _script(items: list[ast.expr]) -> list[ast.expr]:
    """Return X of ["sh", "-c", X]. What follows X is only data for the script."""
    name = _program(_text(items[0])) if items else ""
    if name in _WINDOWS_SHELLS:  # these run all that follows
        flags = (i for i, item in enumerate(items) if _text(item).lower() in _WINDOWS_FLAGS)
        return items[next(flags, len(items)) + 1 :]
    letters, i = _operand([_text(item) for item in items]) if name in _SHELLS else (set(), 0)
    return items[i : i + 1] if "c" in letters else []


def _program(word: str) -> str:
    return re.split(r"[/\\]", word)[-1].lower().removesuffix(".exe")


def _operand(words: list[str]) -> tuple[set[str], int]:
    """Read the options of a shell: their letters, and where the first word after them is."""
    letters, i = set[str](), 1
    while i < len(words) and words[i][:1] in ("-", "+"):
        short = words[i][1:2] != "-"
        letters |= set(words[i][1:]) if short and words[i][0] == "-" else set()
        i += 2 if (short and "o" in words[i]) or words[i] in ("--rcfile", "--init-file") else 1
    return letters, i
