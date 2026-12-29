"""Every user-facing text must have a Portuguese translation."""

import ast
import os
import re
import socket
import string
from pathlib import Path

from linuxredline.core.i18n import catalog
from linuxredline.core.processes import load_process_details

PACKAGE = Path(__file__).resolve().parent.parent / "linuxredline"
PT = catalog("pt-BR")


def _literal_keys():
    for path in PACKAGE.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if (isinstance(node, ast.Call) and getattr(node.func, "id", "") == "t" and node.args
                    and isinstance(node.args[0], ast.Constant) and node.args[0].value):
                yield node.args[0].value
    template = (PACKAGE / "templates" / "report.html.j2").read_text(encoding="utf-8")
    for match in re.finditer(r"""\bt\((["'])((?:\\.|(?!\1).)*)\1""", template):
        yield match.group(2).replace("\\'", "'")


def test_every_text_has_a_portuguese_translation():
    assert sorted({key for key in _literal_keys() if key not in PT}) == []


def test_translations_keep_the_same_placeholders():
    def fields(text):
        return {name for _, name, _, _ in string.Formatter().parse(text) if name is not None}

    broken = [key for key, value in PT.items() if "{" in key and fields(key) != fields(value)]
    assert broken == []


def test_process_details_with_a_listening_socket():
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        payload = load_process_details(os.getpid())
    assert payload["error"] is None
    assert any(c.status == "LISTEN" for c in payload["connections"])
