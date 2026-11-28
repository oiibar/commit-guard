from __future__ import annotations

import sys
from pathlib import Path

import pytest

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "features"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import context

CASES = {
    "Python": ("import os\n\ndef run(cmd):\n    x = 1\n    os.system(cmd)\n    return x\n\nprint(1)\n", 5, 3, 6),
    "PHP": ("<html>\n<?php\nfunction q($id) {\n  $s = 1;\n  mysql_query($id);\n}\n?>\n</html>\n", 5, 3, 6),
    "JavaScript": ("const a = 1;\napp.get('/', (req, res) => {\n  const b = 2;\n  res.send(req.q);\n});\n", 4, 2, 5),
    "TypeScript": ("class A {\n  m(x: string): void {\n    const y = 1;\n    eval(x);\n  }\n}\n", 4, 2, 5),
    "Java": ("class A {\n  void m(String s) {\n    int y = 1;\n    exec(s);\n  }\n}\n", 4, 2, 5),
}


@pytest.mark.parametrize("lang", CASES)
def test_finds_enclosing_function(lang):
    code, line, start, end = CASES[lang]
    c = context.extract(code, lang, line, line)
    assert c.found and (c.start, c.end) == (start, end)
    assert code.split("\n")[line - 1] in c.function_text


def test_one_line_arrow_is_skipped_for_the_outer_function():
    code = "function f(xs) {\n  let a = 0;\n  return xs.map(x => x.y);\n}\n"
    c = context.extract(code, "JavaScript", 3, 3)
    assert c.found and (c.start, c.end) == (1, 4)


def test_top_level_code_falls_back_to_window():
    code = "\n".join(f"line{i}" for i in range(1, 41))
    c = context.extract(code, "Python", 20, 20)
    assert not c.found and (c.start, c.end) == (5, 35)
    assert "line20" in c.function_text


def test_unparseable_or_unknown_language_falls_back_without_error():
    code = "\n".join(f"x{i} = (" for i in range(1, 10))
    assert not context.extract(code, "Python", 5, 5).found
    assert not context.extract(code, "Cobol", 5, 5).found


def test_long_function_keeps_window_around_alert():
    body = "\n".join(f"    v{i} = {i}" for i in range(1, 100))
    code = f"def big():\n{body}\n"
    c = context.extract(code, "Python", 50, 50)
    assert c.found and (c.start, c.end) == (25, 75)
    assert "v49 = 49" in c.function_text


def test_alert_snippet_is_alert_lines_plus_minus_three():
    code = "\n".join(f"l{i}" for i in range(1, 21))
    c = context.extract(code, "Python", 10, 11)
    assert c.alert_snippet == "\n".join(f"l{i}" for i in range(7, 15))
