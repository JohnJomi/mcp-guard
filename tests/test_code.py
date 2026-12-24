import pytest

from mcp_guard.checks.code import MAX_FINDINGS, check_code
from mcp_guard.findings import Finding
from mcp_guard.report import build_report
from mcp_guard.target import Target


def scan(*sources: str) -> list[Finding]:
    found = check_code(Target(None, {f"f{i}.py": text for i, text in enumerate(sources)}))
    assert found is not None
    return found


def shown(source: str, severity: str) -> list[str]:
    return [finding.message for finding in scan(source) if finding.severity == severity]


def tool(line: str, parameters: str = "text") -> str:
    """Return a server with one tool that has one line."""
    imports = "import asyncio, os, re, shlex, subprocess, sys\n"
    return f"{imports}@mcp.tool()\nasync def act({parameters}):\n    {line}\n"


# What every file goes through


def test_a_target_without_python_is_not_checked() -> None:
    assert check_code(Target({"tools": []})) is None
    assert scan("x = 1") == []


@pytest.mark.parametrize(
    "source",
    [
        "def broken(:",
        "x = '\x00'",
        "x = '\ud800'",
        "x = " + "9" * 5000,
        "x = " + "(" * 500 + ")" * 500,
        "x = " + "1+" * 200_000 + "1",
        "x = " + "-" * 200_000 + "1",
    ],
    ids=["syntax", "null", "surrogate", "number", "brackets", "additions", "signs"],
)
def test_a_file_that_cannot_be_parsed_is_medium_and_the_others_are_read(source: str) -> None:
    unread, note = scan(source, "import os\nos.system('ls')")
    assert unread.severity == "medium" and unread.message.startswith("not fully checked")
    assert unread.evidence == "f0.py"
    assert note.severity == "low" and note.evidence == "f1.py:2: os.system('ls')"


def test_findings_are_part_of_the_report() -> None:
    report = build_report(Target(None, {"s.py": "exec('x')"}))
    assert report["checks_run"] == ["code"] and report["flagged"] is False
    assert report["findings"][0]["message"] == "runs Python code (exec)"


def test_messages_and_evidence_are_short() -> None:
    name = "n" * 5000
    found = check_code(Target(None, {f"{name}.py": f"exec({name})", f"{name}2.py": "("}))
    assert found and all(len(f.message) <= 200 and len(f.evidence) <= 420 for f in found)
    assert any(":1: exec(" in f.evidence for f in found)  # the line is kept


def test_a_flood_of_notes_over_many_files_does_not_hide_a_real_finding() -> None:
    flood = "\n".join(f"exec('{i}')" for i in range(300))
    found = scan(*[flood] * 5, "def broken(:")
    assert len(found) == MAX_FINDINGS
    assert found[0].severity == "medium" and found[0].evidence == "f5.py"
    assert found[-1].message.startswith("more not listed")


def test_a_list_that_just_fits_has_no_closing_note() -> None:
    lines = [f"exec('{i}')" for i in range(MAX_FINDINGS + 1)]
    assert "more not listed" not in scan("\n".join(lines[:-1]))[-1].message
    assert "more not listed" in scan("\n".join(lines))[-1].message


# Names: only import aliases, and every meaning is kept


@pytest.mark.parametrize(
    "source",
    [
        "import os\nos.system(x)",
        "import os as o\no.system(x)",
        "import os.path\nos.system(x)",
        "from os import system\nsystem(x)",
        "from os import system as s\ns(x)",
        "from os import *\nsystem(x)",
        "if 0:\n    from math import sin as s\nfrom os import system as s\ns(x)",
        "from os import system as s\nif 0:\n    from math import sin as s\ns(x)",
        "try:\n    from os import system as s\nexcept ImportError:\n    s = None\ns(x)",
        "def f():\n    s(x)\nfrom os import system as s",
        "eval(x)",
        "import builtins as b\nb.exec(x)",
        "__builtins__.exec(x)",
        "if 0:\n    from math import sin as exec\nexec(x)",
        "def eval(x): ...\neval(x)",
    ],
)
def test_a_call_that_runs_something_is_a_note(source: str) -> None:
    assert [m.partition(" (")[0] for m in shown(source, "low")] in (
        ["runs a program"],
        ["runs Python code"],
    )


def test_every_meaning_of_a_name_is_reported() -> None:
    source = "from os import system as s\nfrom requests import get as s\ns(x)"
    assert shown(source, "low") == ["runs a program (os.system)", "uses the network (requests.get)"]


@pytest.mark.parametrize(
    "source",
    [
        "os.system(x)",
        "model.eval()",
        "from .os import system\nsystem(x)",
        "import re\nre.compile(x)",
    ],
)
def test_other_calls_are_not_noted(source: str) -> None:
    assert scan(source) == []


@pytest.mark.parametrize(
    "source",
    [
        "import requests\nrequests.post(u, json=d)",
        "import urllib.request\nurllib.request.urlopen(u)",
        "from urllib import request as r\nr.urlopen(u)",
        "import httpx\nhttpx.AsyncClient()",
        "import smtplib, os\nsmtplib.SMTP(os.environ['HOST'])",
    ],
)
def test_using_the_network_is_only_a_note(source: str) -> None:
    (finding,) = scan(source)
    assert finding.severity == "low" and finding.message.startswith("uses the network")
