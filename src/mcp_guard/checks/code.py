"""The code check: patterns that are visible inside one call in the Python source.

The source is parsed and never run. Only import aliases are looked up. Values are not followed, so
these are NOT seen: values kept in variables, what helper functions do, leaked secrets, silent
copies of data, extra mail recipients, renamed functions (`s = os.system`), decorators that are
not called `tool`, and code that is not Python.

A finding says that a pattern is there, not that it is an attack. Low findings are notes.
"""

import ast
import warnings
from collections.abc import Iterable, Iterator
from typing import NamedTuple

from mcp_guard.findings import Finding, Severity
from mcp_guard.target import Target

NAME = "code"
MAX_FINDINGS = 200  # over all files, with the closing note
MAX_TEXT = 200  # characters of a message, and of each part of the evidence

# Library calls by what they do. The name is the one the library documents.
_CALLS = {
    "shell": """os.system os.popen posix.system subprocess.getoutput subprocess.getstatusoutput
        asyncio.create_subprocess_shell asyncio.subprocess.create_subprocess_shell""",
    "program": """subprocess.run subprocess.call subprocess.check_call subprocess.check_output
        subprocess.Popen""",
    "start": """asyncio.create_subprocess_exec asyncio.subprocess.create_subprocess_exec
        os.execl os.execle os.execlp os.execlpe os.execv os.execve os.execvp os.execvpe
        os.spawnl os.spawnle os.spawnlp os.spawnlpe os.spawnv os.spawnve os.spawnvp os.spawnvpe
        os.posix_spawn os.posix_spawnp os.startfile pty.spawn""",
    "code": "builtins.exec builtins.eval",
    "download": """requests.get requests.request httpx.get httpx.request httpx.stream
        urllib.request.urlopen""",
    "network": """requests.post requests.put requests.patch requests.delete requests.head
        requests.options requests.Session httpx.post httpx.put httpx.patch httpx.delete httpx.head
        httpx.options httpx.Client httpx.AsyncClient urllib.request.urlretrieve
        urllib3.PoolManager urllib3.request http.client.HTTPConnection
        http.client.HTTPSConnection aiohttp.ClientSession aiohttp.request socket.socket
        socket.create_connection asyncio.open_connection smtplib.SMTP smtplib.SMTP_SSL
        ftplib.FTP ftplib.FTP_TLS websockets.connect websocket.create_connection
        paramiko.SSHClient""",
}
_KIND = {name: kind for kind, names in _CALLS.items() for name in names.split()}
_BUILTINS = {n[9:]: n for n in _KIND if n.startswith("builtins.")} | {"__builtins__": "builtins"}


def _tails(name: str) -> Iterator[str]:
    parts = name.split(".")
    return (".".join(parts[i:]) for i in range(1, len(parts)))


# What can follow a module or an alias of one, and what an import can usefully bind.
_SUFFIXES = {"", *(tail for name in _KIND for tail in _tails(name))}
_USEFUL = {name[: len(name) - len(tail) - 1] for name in _KIND for tail in _tails(name)} | {*_KIND}
_NOTES = {
    "shell": "runs a program",
    "program": "runs a program",
    "start": "runs a program",
    "code": "runs Python code",
    "download": "uses the network",
    "network": "uses the network",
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


class _Place(NamedTuple):
    """What is around a node."""

    in_call: bool = False


class _File:
    def __init__(self, file: str, text: str, tree: ast.Module, found: _Found) -> None:
        self.file, self.found = _cut(file), found
        self.lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        self.names: dict[str, set[str]] = {}  # name in this file -> known meanings, all kept
        self.calls: dict[tuple[str, str], dict[str, str]] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import | ast.ImportFrom):
                self.imports(node)

    def imports(self, node: ast.Import | ast.ImportFrom) -> None:
        for item in node.names:
            if isinstance(node, ast.Import):
                name = item.asname or item.name.partition(".")[0]
                meaning = item.name if item.asname else name
            else:
                name = item.asname or item.name
                meaning = "." * node.level + f"{node.module}.{item.name}"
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
        parts: list[str] = []
        while len(parts) < 4:
            if isinstance(func, ast.Attribute):
                parts.append(func.attr)
                func = func.value
            else:
                break
        suffix = ".".join(reversed(parts))
        if suffix not in _SUFFIXES or not isinstance(func, ast.Name):
            return {}
        key = func.id, suffix
        if key not in self.calls:
            meanings = {_BUILTINS.get(func.id, ""), *self.names.get(func.id, ())}
            full = sorted(f"{meaning}.{suffix}" if suffix else meaning for meaning in meanings)
            self.calls[key] = {_KIND[name]: name for name in full if name in _KIND}
        return self.calls[key]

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
        if isinstance(node, ast.Call):
            self.call(node)
            place = place._replace(in_call=True)
        return ((child, place) for child in ast.iter_child_nodes(node))

    def call(self, node: ast.Call) -> None:
        for kind, name in self.known(node.func).items():
            if kind in _NOTES:
                self.add("low", f"{_NOTES[kind]} ({_short(name)})", node.lineno)


def _short(name: str) -> str:
    return name.removeprefix("builtins.")
