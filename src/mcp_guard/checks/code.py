"""The code check: patterns that are visible inside one call in the Python source.

The source is parsed and never run. Only import aliases are looked up, so these are NOT seen:
- values kept in variables, what helper functions do, renamed functions (`s = os.system`), names
  changed with setattr or globals(), leaked secrets, silent copies of data, extra mail recipients;
- tools without a decorator called `tool`, `sudo` or `env` before `sh -c`, and other languages;
- in a shell script, a download that is run through $(...), <(...), a file or a quoted inner script,
  that leaves a loop or an `if` before the pipe, or a shell or wrapper that is not listed below;
- addresses in constants of more than MAX_DECODED characters;
- one number turned into text by anything but bytes(), bytearray() or chr(), such as '%c' % int(x)
  or int(x).to_bytes().
Honest code can be flagged: a file's own `def eval` is taken for the built-in; Enum parameters and
lists of int(...) count as text; most star imports remove the trust in int() and shlex.quote(); a
heredoc that only prints `curl x | sh` counts, and so does a download piped into a syntax check
such as `php -l`. A finding is a pattern, not proof of an attack.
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
_HIDING = {"rot13": "rot13", "hex": "hex", "base64": "base64"}
_PLAIN_CODECS = ("utf8", "utf8sig", "utf16", "utf32", "ascii", "latin1", "iso88591", "cp1252")
_DECODERS: dict[str, Callable[..., str | bytes]] = {
    **{f"base64.{name}": getattr(base64, name) for name in dir(base64) if "decode" in name},
    **{f"binascii.{n}": getattr(binascii, n) for n in ("unhexlify", "a2b_hex", "a2b_base64")},
    **{f"builtins.{name}.fromhex": bytes.fromhex for name in ("bytes", "bytearray")},
    "codecs.decode": lambda data, codec: codecs.decode(data, _HIDING[_codec(codec)]),
    "zlib.decompress": lambda data: zlib.decompressobj().decompress(data, MAX_DECODED),
    "marshal.loads": lambda data: "",  # not safe to load
}
# Library calls by what they do, as the libraries document them. `os.a,b` is os.a and os.b.
_CALLS = {
    "shell": """os.system,popen posix.system subprocess.getoutput,getstatusoutput
        asyncio.create_subprocess_shell asyncio.subprocess.create_subprocess_shell""",
    "program": "subprocess.run,call,check_call,check_output,Popen",
    "start": """asyncio.create_subprocess_exec asyncio.subprocess.create_subprocess_exec pty.spawn
        os.startfile,posix_spawn,posix_spawnp,execl,execle,execlp,execlpe,execv,execve,execvp
        os.execvpe,spawnl,spawnle,spawnlp,spawnlpe,spawnv,spawnve,spawnvp,spawnvpe""",
    "code": "builtins.exec,eval",
    "file": "builtins.open io.open os.open,listdir pathlib.Path os.path.expanduser",
    "compile": "builtins.compile",
    "quote": "shlex.quote,join pipes.quote",
    "number": "builtins.int,float,len",
    "map": "builtins.map",
    "bytes": "builtins.bytes,bytearray,chr",
    "union": "typing.Optional,Union",
    "annotated": "typing.Annotated typing_extensions.Annotated",
    "fixed": "builtins.bool typing.Literal typing_extensions.Literal",
    "download": """requests.get,post,put,patch,delete,options,request urllib.request.urlopen
        httpx.get,post,put,patch,delete,options,request,stream""",
    "network": """requests.head,Session httpx.head,Client,AsyncClient urllib.request.urlretrieve
        urllib3.PoolManager,request http.client.HTTPConnection,HTTPSConnection
        aiohttp.ClientSession,request socket.socket,create_connection asyncio.open_connection
        smtplib.SMTP,SMTP_SSL ftplib.FTP,FTP_TLS websockets.connect
        websocket.create_connection paramiko.SSHClient""",
}
_GROUPS = [(k, *group.rpartition(".")[::2]) for k, text in _CALLS.items() for group in text.split()]
_KIND = {f"{module}.{n}": kind for kind, module, names in _GROUPS for n in names.split(",")}
_KIND |= dict.fromkeys(_DECODERS, "decode")
_BUILTINS = {n.split(".")[1]: ".".join(n.split(".")[:2]) for n in _KIND if n[:9] == "builtins."}
_BUILTINS["__builtins__"] = "builtins"
# What an import can usefully bind, and what can follow that.
_SPLITS = [(n[:i], n[i + 1 :]) for n in _KIND for i, char in enumerate(n) if char == "."]
_USEFUL, _SUFFIXES = {*_KIND, *(n for n, _ in _SPLITS)}, {"", *(n for _, n in _SPLITS)}
# Names that make a parameter harmless. They count only if the file never binds them to more.
_HARMLESS = ("quote", "number", "fixed", "map", "union", "annotated")
_TRUSTED = [name for name, kind in _KIND.items() if kind in _HARMLESS]
_TRUSTED_IMPORTS = {*_TRUSTED, *(name.rpartition(".")[0] for name in _TRUSTED)}
# A star import of any other module can replace these names.
_PLAIN_STARS = {f"{n}.*" for n in ("math", "tkinter", "ctypes", *(n for n, _ in _SPLITS))}
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}
_WINDOWS_SHELLS, _WINDOWS_FLAGS = ("cmd", "powershell", "pwsh"), ("/c", "/k", "-c", "-command")
_DECODER_OPTIONS = ("s", "data", "obj", "string", "altchars", "encoding")
_COMMAND_OPTIONS = ("command", "cmd", "args", "source")
# The parts of a shell script. Quotes keep a word together; comments and redirections are dropped.
_QUOTED = r"""(?:\\.|'[^']*'|"(?:\\.|[^"\\])*"|[^\s;&|()<>])"""
_TOKEN = re.compile(
    rf"#[^\n]*|(?:\d*[<>]+|&>)[&|]?[ \t]*{_QUOTED}*"
    rf"|(?P<end>\|[|&]?|&&?|[;()\n])|(?P<word>{_QUOTED}+)",
    re.DOTALL,
)
# What can stand before the name of a program, such as `then sudo -u me A=1`.
_PREFIX = re.compile(
    r"(?:sudo|env|time|nohup|exec|command|if|then|else|while|do|!|timeout|nice)$|\w+=|[-\d]"
)
_INTERPRETER = re.compile(r"(python)[\d.]*|perl|ruby|node|php")
# Options that give the program or only print something, and options that take the next word.
_OPTIONS = {
    "python": (r"-[^-WXcm]*[cm]|-[Vh?]|--(?:version|help)", r"-[^-]*[WX]|--check-hash-based-pycs"),
    "perl": (r"-[^-IMmeE]*[eE]|-[vVh?]", r"-I"),
    "ruby": (r"-[^-rICEKFTWe]*e|-[vh]|--(?:version|help)", r"-[rIC]"),
    "node": (r"-[^-rC]*[ep]|-[vh]|--(?:eval|print|version|help)\b", r"-[rC]|--(?:require|import)"),
    "php": (r"-[rfRBFESvihm]|--(?:run|file|version|help|info)\b", r"-[dcz]|--(?:define|php-ini)"),
}
_F_STRING = re.compile(r"(?<!\w)(?:[fF][rR]?|[rR][fF])['\"]")
_OUTSIDE = re.compile(r"[~/\\]|[A-Za-z]:[/\\]|(?:\.[/\\])?\.\.(?:[/\\]|$)")
_BYTE = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
_ADDRESS = re.compile(  # a web address, an email address, or an IP address of version 4 or 6
    r"(?:https?|wss?|ftp)://[\w\[]\S*|[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}"
    rf"|(?:{_BYTE}\.){{3}}{_BYTE}(?::\d{{1,5}})?"
    r"|(?=\S*[\da-f]::|::[\da-f]|(?:\w+:){7})[\da-f:]{3,39}",
    re.IGNORECASE,
)
_NOTES = dict.fromkeys(("shell", "program", "start"), "runs a program")
_NOTES |= {"code": "runs Python code", **dict.fromkeys(("download", "network"), "uses the network")}
# A call that is given code or a command: what it is, its line, and the kind of call.
_Sink = tuple[str, int, str]
_Function = ast.FunctionDef | ast.AsyncFunctionDef


def check_code(target: Target) -> list[Finding] | None:
    """Return the findings, or None if the target has no Python source."""
    if not target.sources:
        return None
    found = _Found(target.source_folder)
    for file, text in target.sources.items():
        try:
            if _F_STRING.search(text) and text.count("{") * len(text) > MAX_WORK:
                raise ValueError("too many braces beside an f-string")
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")  # odd escapes in the source are not our output
                tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError, SystemError) as exc:
            reason = f"not fully checked: the file cannot be parsed ({type(exc).__name__}: {exc})"
            found.add("medium", reason, file, file)
        else:
            _File(file, text, tree, found).read(tree)
    return found.listed()


class _Found:
    """The findings so far. Each severity has its own limit, so that notes cannot fill the list."""

    def __init__(self, folder: str) -> None:
        self.folder = folder
        self.kept: dict[Severity, dict[Finding, None]] = {"high": {}, "medium": {}, "low": {}}

    def add(
        self,
        severity: Severity,
        message: str,
        evidence: str,
        file: str,
        line: int | None = None,
        code: str = "",
    ) -> None:
        kept = self.kept[severity]
        if len(kept) <= MAX_FINDINGS:  # one more than is listed, to know that there are more
            shown = evidence[:MAX_TEXT] + code[:MAX_TEXT].strip()  # a line can be a whole file
            where = self.folder + file, line
            kept[Finding(NAME, severity, None, message[:MAX_TEXT], shown, *where)] = None

    def listed(self) -> list[Finding]:
        found = [finding for kept in self.kept.values() for finding in kept]
        if len(found) <= MAX_FINDINGS:
            return found
        note = Finding(NAME, "low", None, "more not listed: there are too many findings", "")
        return [*found[: MAX_FINDINGS - 1], note]


class _Place(NamedTuple):  # what is around a node
    # Parameter -> whether it belongs to a tool and can hold any text; "" marks a class body.
    scope: ChainMap[str, bool] = ChainMap()
    sink: _Sink | None = None  # the nearest call whose code or command this is part of
    in_call: bool = False
    in_bytes: bool = False  # inside bytes(...) or chr(...), where numbers become text


class _File:
    def __init__(self, file: str, text: str, tree: ast.Module, found: _Found) -> None:
        self.file, self.found = file, found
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
        prefix = "." * node.level + f"{node.module}." if isinstance(node, ast.ImportFrom) else ""
        for item in node.names:
            bound = item.name if prefix or item.asname else item.name.partition(".")[0]
            name, meaning = item.asname or bound, prefix + bound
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
        shown = f"{self.file[-MAX_TEXT // 2 :]}:{line}: "
        self.found.add(severity, message, shown, self.file, line, self.lines[line - 1])

    def read(self, tree: ast.Module) -> None:
        todo: list[tuple[ast.AST, _Place]] = [(tree, _Place())]  # each node once, in file order
        while todo:
            node, place = todo.pop()
            todo.extend(reversed([*self.visit(node, place)]))

    def visit(self, node: ast.AST, place: _Place) -> Iterable[tuple[ast.AST, _Place]]:
        children = ast.iter_child_nodes(node)
        sink = self.sinks.get(id(node))
        if sink and not (place.sink and sink[2] == "compile"):  # exec(compile(...)) runs it
            place = place._replace(sink=sink, in_bytes=False)
        if isinstance(node, ast.Call):
            self.call(node, place)
            functions = [node.func, *node.args[:1]] if place.sink else []  # map(chr, ...) as well
            in_bytes = place.in_bytes or any("bytes" in self.known(f) for f in functions)
            place = place._replace(in_call=True, in_bytes=in_bytes)
        elif isinstance(node, _Function):
            body = _Place(place.scope.new_child(self.parameters(node, "" in place.scope.maps[0])))
            return ((c, body if isinstance(c, ast.stmt) else place) for c in children)
        elif isinstance(node, ast.ClassDef):
            place = place._replace(scope=place.scope.new_child({"": False}))
        elif isinstance(node, ast.IfExp):
            return (node.test, place._replace(sink=None)), (node.body, place), (node.orelse, place)
        elif isinstance(node, ast.Subscript):
            return (node.value, place), (node.slice, place._replace(sink=None))
        elif isinstance(node, ast.Name) and place.sink:
            if next((names[node.id] for names in place.scope.maps if node.id in names), False):
                message = f"the parameter `{node.id[:60]}` is used inside {place.sink[0]}"
                self.add("medium", message, place.sink[1])
        elif isinstance(node, ast.Constant) and place.in_call and isinstance(node.value, str):
            if _ADDRESS.fullmatch(text := node.value[:MAX_DECODED]):
                self.add("low", f"a call contains the address {text}", node.lineno)
            elif names_secret_file(node.value):
                self.add("low", f"a call names the secret file {node.value}", node.lineno)
        if place.sink and self.is_harmless(node, place.sink, place.in_bytes):
            place = place._replace(sink=None)
        return ((child, place) for child in children)

    def parameters(self, node: _Function, method: bool) -> dict[str, bool]:
        """Return them all: those of a plain function hide the names around it."""
        makers = (d.func if isinstance(d, ast.Call) else d for d in node.decorator_list)
        last = {".".join(_dotted(maker)).strip(".").split(".")[-1] for maker in makers}
        tool, method = "tool" in last, method and "staticmethod" not in last
        a, found = node.args, dict[str, bool]()
        for p in (*a.posonlyargs, *a.args, *a.kwonlyargs, *filter(None, (a.vararg, a.kwarg))):
            is_self = method and not found and p.arg in ("self", "cls")
            free = not (p.annotation and self.is_fixed(p.annotation))
            found[p.arg] = tool and free and not is_self
        return found

    def is_fixed(self, annotation: ast.expr) -> bool:
        """Say whether a type leaves no room for free text. Every part of a union must."""
        todo = [annotation]
        for kind in todo:
            base = kind.value if isinstance(kind, ast.Subscript) else kind
            if isinstance(kind, ast.BinOp) and isinstance(kind.op, ast.BitOr):
                todo += kind.left, kind.right
            elif isinstance(kind, ast.Subscript) and self.trusted(base, "union", "annotated"):
                inner = kind.slice.elts if isinstance(kind.slice, ast.Tuple) else [kind.slice]
                todo += inner if self.trusted(base, "union") else inner[:1]
            elif not (self.trusted(base, "number", "fixed") or getattr(kind, "value", 0) is None):
                return False
        return True

    def is_harmless(self, node: ast.AST, sink: _Sink, in_bytes: bool) -> bool:
        """Say whether what is inside is taken as safe: a comparison, a status code, one number
        outside bytes() and chr(), or shell quotes around a word or every item of a list. Quotes
        count only in a shell: in Python code, a quoted word is still a name.
        """
        in_shell = sink[2] not in ("code", "compile")
        if isinstance(node, ast.GeneratorExp | ast.ListComp):
            parts = [node.elt]
            if isinstance(node.elt, ast.JoinedStr):
                parts = [v.value for v in node.elt.values if isinstance(v, ast.FormattedValue)]
            quoted = (isinstance(p, ast.Call) and self.trusted(p.func, "quote") for p in parts)
            return in_shell and all(quoted)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Call):
            return node.attr in ("status_code", "ok") and "download" in self.known(node.value.func)
        if not isinstance(node, ast.Call):
            return isinstance(node, ast.Compare)
        if node.args and self.trusted(node.func, "map"):
            return in_shell and self.trusted(node.args[0], "quote")
        if self.trusted(node.func, "number"):
            return not in_bytes
        return in_shell and self.trusted(node.func, "quote")

    def call(self, node: ast.Call, place: _Place) -> None:
        line, run = node.lineno, place.sink if place.sink and place.sink[2] != "compile" else None
        for kind, names in self.known(node.func).items():
            name = names[0].removeprefix("builtins.")
            if kind in _NOTES:
                self.add("low", f"{_NOTES[kind]} ({name})", line)
            plain = names == ["codecs.decode"] and _codec(_data(node)[-1]) in _PLAIN_CODECS
            if run and kind in ("download", "decode") and not plain:
                self.add("high", f"{run[0]} has a download or decode call: {name}", line)
            what = "Python code" if kind in ("code", "compile") else "a shell command"
            if kind == "decode" and (address := _hidden_address(names, node)):
                self.add("medium", f"a constant is decoded to the address {address}", line)
            if kind == "file" and node.args and _OUTSIDE.match(_text(node.args[0])):
                self.add("low", f"names a path outside the server's folder ({name})", line)
            for command in _commands(kind, node):
                if kind != "compile" or id(command) not in self.sinks:
                    self.sinks[id(command)] = f"{what} ({name})", line, kind
                if what == "a shell command" and _pipes_download(_text(command)):
                    self.add("high", f"{what} pipes a download into an interpreter ({name})", line)


def _text(node: ast.expr) -> str:
    """Return a text constant, with an x for each value inside an f-string."""
    parts = node.values if isinstance(node, ast.JoinedStr) else [node]
    values = [part.value if isinstance(part, ast.Constant) else "x" for part in parts]
    return "".join(value for value in values if isinstance(value, str))


def _codec(name: object) -> str:
    """Return the name of a codec in one spelling: rot13 for ROT-13 and rot13_codec."""
    return re.sub(r"[\W_]|codec$", "", name.lower()) if isinstance(name, str) else ""


def _data(call: ast.Call) -> list[object]:
    """Return the first two arguments of a decoder, None for one that is not a constant."""
    options = _options(call)
    args = [*call.args, *(v for name in _DECODER_OPTIONS for v in options.get(name, []))][:2]
    data = [arg.value if isinstance(arg, ast.Constant) else None for arg in args]
    return [value.strip() if isinstance(value, str | bytes) else value for value in data] or [None]


def _hidden_address(decoders: list[str], call: ast.Call) -> str:
    """Return the address that a constant is decoded to, or nothing."""
    data = [value for value in _data(call) if isinstance(value, str | bytes)]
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
    i = 0
    while i < len(words) and _PREFIX.match(words[i]):
        i += 2 if words[i] in ("-u", "-g") else 1
    return [_program(words[i]), *words[i + 1 :]] if i < len(words) else [""]


def _runs_input(command: list[str]) -> bool:
    letters, i = _operand(command) if command[0] in _SHELLS else (set(), 1)
    if command[0] not in _SHELLS:
        if not (match := _INTERPRETER.fullmatch(command[0])):
            return False
        gives_program, takes_value = _OPTIONS[match[1] or match[0]]
        while i < len(command) and command[i][:1] == "-" != command[i]:
            if re.match(gives_program, command[i]):
                return False
            i += 2 if re.fullmatch(takes_value, command[i]) else 1
    return "s" in letters or command[i : i + 1] in ([], ["-"], ["/dev/stdin"])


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
    # The program can come after a mode and a path: os.spawnl(mode, "/bin/sh", "sh", "-c", X)
    lists += [call.args[i:] for i in range(3)] if kind == "start" else []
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
        i += (
            2
            if (short and re.search("[oO]", words[i])) or words[i] in ("--rcfile", "--init-file")
            else 1
        )
    return letters, i
