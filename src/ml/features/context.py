"""Step 5.1: enclosing function of each alert in the pre-fix file (tree-sitter), with a line-window fallback."""
from __future__ import annotations

import argparse
import sys
from functools import cache, lru_cache
from pathlib import Path
from typing import NamedTuple

import pandas as pd

ML_ROOT = Path(__file__).resolve().parents[1]
if str(ML_ROOT) not in sys.path:
    sys.path.insert(0, str(ML_ROOT))

import utils

STAGE = "[features/context]"
CFG = utils.load_config()["context"]
JS_FUNCS = {"function_declaration", "function_expression", "generator_function_declaration", "arrow_function",
            "method_definition"}
FUNC_TYPES = {
    "Python": {"function_definition"},
    "PHP": {"function_definition", "method_declaration", "anonymous_function", "arrow_function"},
    "JavaScript": JS_FUNCS,
    "TypeScript": JS_FUNCS,
    "Java": {"method_declaration", "constructor_declaration", "lambda_expression"},
}


class Context(NamedTuple):
    found: bool
    start: int
    end: int
    function_text: str
    alert_snippet: str
    parse_error: bool


def log(msg: str) -> None:
    print(f"{STAGE} {msg}", flush=True)


@cache
def parser(language: str, tsx: bool = False):
    from tree_sitter import Language, Parser

    if language == "Python":
        import tree_sitter_python as m
        lang = m.language()
    elif language == "PHP":
        import tree_sitter_php as m
        lang = m.language_php()
    elif language == "JavaScript":
        import tree_sitter_javascript as m
        lang = m.language()
    elif language == "TypeScript":
        import tree_sitter_typescript as m
        lang = m.language_tsx() if tsx else m.language_typescript()
    elif language == "Java":
        import tree_sitter_java as m
        lang = m.language()
    else:
        return None
    return Parser(Language(lang))


@lru_cache(maxsize=4)
def tree(code: str, language: str, tsx: bool):
    p = parser(language, tsx)
    return None if p is None else p.parse(code.encode("utf-8", "surrogatepass"))


def enclosing(code: str, language: str, row: int, tsx: bool) -> tuple[tuple[int, int] | None, bool]:
    t = tree(code, language, tsx)
    if t is None:
        return None, True
    best = None
    stack = [t.root_node]
    while stack:
        n = stack.pop()
        a, b = n.start_point[0], n.end_point[0]
        if a <= row <= b:
            if n.type in FUNC_TYPES[language] and b > a and (best is None or b - a < best[1] - best[0]):
                best = (a, b)
            stack.extend(n.children)
    return best, t.root_node.has_error


def extract(code: str, language: str, start_line: int, end_line: int, path: str = "") -> Context:
    lines = code.split("\n")
    s, e = start_line - 1, end_line - 1
    pad = CFG["snippet_pad"]
    snippet = "\n".join(lines[max(0, s - pad):e + pad + 1])
    try:
        span, broken = enclosing(code, language, s, path.endswith(".tsx"))
    except Exception:
        span, broken = None, True
    if span is None:
        a, b = max(0, s - CFG["window"]), min(len(lines) - 1, e + CFG["window"])
    else:
        a, b = span
        if b - a + 1 > CFG["max_func_lines"]:
            w = CFG["long_func_window"]
            a, b = max(a, s - w), min(b, e + w)
    return Context(span is not None, a + 1, b + 1, "\n".join(lines[a:b + 1]), snippet, broken)


def main(argv=None, interim: Path | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--limit", type=int, default=None, help="only the first N alerts")
    args = ap.parse_args(argv)
    interim = interim or utils.data_dir("interim")
    alerts = pd.read_parquet(interim / "alerts_labeled.parquet",
                             columns=["alert_id", "file_change_id", "language", "path", "start_line", "end_line"])
    if args.limit:
        alerts = alerts.head(args.limit)
    alerts = alerts.sort_values(["file_change_id", "alert_id"], kind="stable")
    code = pd.read_parquet(interim / "files_clean.parquet", columns=["file_change_id", "code_before"],
                           filters=[("file_change_id", "in", list(set(alerts.file_change_id)))])
    code = dict(zip(code.file_change_id, code.code_before))
    ctx = [extract(code[r.file_change_id], r.language, r.start_line, r.end_line, r.path) for r in alerts.itertuples()]
    out = pd.concat([alerts[["alert_id", "language"]].reset_index(drop=True),
                     pd.DataFrame(ctx, columns=Context._fields)], axis=1)
    assert len(out) == len(alerts)
    out.drop(columns="language").to_parquet(interim / "context_v1.parquet", index=False)
    for lang, cov in out.groupby("language").found.mean().items():
        log(f"coverage {lang}: {cov:.1%}")
    log(f"coverage all: {out.found.mean():.1%}; wrote {interim / 'context_v1.parquet'}")


if __name__ == "__main__":
    main()
