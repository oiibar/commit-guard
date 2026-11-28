from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "features"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import context
import inputs

DIFF = ("@@ -3,3 +3,2 @@ def near():\n a\n-near_alert_line\n c\n"
        "@@ -40,2 +39,3 @@ def far():\n x\n+far_added_line\n z\n")
CODE = "\n".join(f"line{i}" for i in range(1, 60))


def ctx(start=4, end=4):
    return context.extract(CODE, "Python", start, end)


def build(variant, start=4, msg="Fix CVE-2020-1234 (CWE-79) in login"):
    return inputs.pair(variant, "python.rule.x", "Python", "semgrep says", ctx(start, start), DIFF, msg, start, start)


def test_mask_drops_hunks_near_alert_and_all_line_numbers():
    masked, left = inputs.mask_diff(DIFF, 4, 4, 10)
    assert left == 1
    assert "near_alert_line" not in masked and "far_added_line" in masked
    assert "@@" not in masked and not re.search(r"\d", masked.replace("far_added_line", ""))


def test_mask_always_drops_the_nearest_hunk_so_an_empty_diff_says_nothing():
    masked, left = inputs.mask_diff(DIFF, 20, 20, 10)
    assert left == 1 and "near_alert_line" not in masked and "far_added_line" in masked
    assert inputs.mask_diff("@@ -90,2 +90,2 @@\n-a\n+b\n", 4, 4, 10) == ("", 0)


def test_mask_pad_boundary_and_no_newline_marker():
    diff = ("@@ -1,3 +1,3 @@\n-p\n+q\n r\n@@ -25,1 +25,1 @@\n-s\n+t\n"
            "@@ -89,2 +89,2 @@\n-x\n+y\n\\ No newline at end of file\n")
    masked, left = inputs.mask_diff(diff, 14, 14, 10)
    assert left == 2 and "-s" in masked and "-x" in masked and "No newline" not in masked
    masked, _ = inputs.mask_diff(diff, 15, 15, 10)
    assert "-s" not in masked and "-p" in masked


def test_zero_length_hunk_counts_as_its_start_line():
    diff = "@@ -10,0 +11,2 @@\n+a\n+b\n@@ -90,1 +92,1 @@\n-c\n+d\n@@ -200,1 +202,1 @@\n-e\n+f\n"
    masked, left = inputs.mask_diff(diff, 20, 20, 10)
    assert left == 2 and "+a" not in masked and "-e" in masked


def test_mask_message_hides_cve_and_cwe_ids():
    m = inputs.mask_message("Fix CVE-2020-1234 and cwe-79, see CVE-2019-99999")
    assert "2020" not in m and "79" not in m and m.count("CVE-ID") == 2 and "CWE-ID" in m


def test_variants_nest_and_share_text_a():
    v = {k: build(k) for k in ("V0", "V1", "V2", "V3")}
    assert len({a for a, _ in v.values()}) == 1
    assert v["V0"][1] == ""
    assert v["V1"][1].startswith("[FUNC] ")
    assert v["V2"][1].startswith(v["V1"][1]) and v["V3"][1].startswith(v["V1"][1])
    assert "near_alert_line" in v["V2"][1] and "near_alert_line" not in v["V3"][1]
    assert "CVE-2020-1234" in v["V2"][1] and "CVE-2020-1234" not in v["V3"][1]


def test_text_a_holds_rule_language_message_and_whole_snippet():
    a, _ = build("V0")
    assert a.startswith("rule: python.rule.x | lang: Python | semgrep says [ALERT] ")
    assert a.endswith(ctx().alert_snippet)



def test_clip_keeps_exact_prefix_within_budget():
    text = "def f(a, b):\n    return a + b  # " + "word " * 200
    out = inputs.clip(text, 20)
    assert text.startswith(out) and inputs.n_tokens(out) <= 20 and len(out) < len(text)
    assert inputs.clip("short", 20) == "short"


def test_budgets_squeeze_function_first_and_sum_within_room():
    short, long_ = inputs.budgets(50), inputs.budgets(inputs.room() - 100)
    assert short == {k: inputs.B[k] for k in ("msg", "diff", "func")}
    assert long_["msg"] == inputs.B["msg"] and long_["diff"] == 50 and long_["func"] == 0
    assert inputs.budgets(inputs.room() + 10) == {"msg": 0, "diff": 0, "func": 0}


def test_oversized_snippet_keeps_only_the_alert_lines():
    code = "\n".join(("pad " * 120) if i != 10 else "alert_line()" for i in range(1, 30))
    c = context.extract(code, "Python", 10, 10)
    a, _ = inputs.pair("V1", "r", "Python", "m", c, "", "", 10, 10)
    assert a == "rule: r | lang: Python | m [ALERT] alert_line()"


def test_function_clip_is_centred_on_the_alert_line():
    body = "\n".join(f"    value_{i} = compute_something({i})" for i in range(1, 59))
    code = f"def f():\n{body}\n"
    c = context.extract(code, "Python", 45, 45)
    out = inputs.clip_around(c.function_text, 45 - c.start, 60)
    assert "value_44 = " in out and "value_1 = " not in out and inputs.n_tokens(out) <= 60


def test_func_replaces_the_snippet_lines_with_one_marker():
    _, b = build("V1", start=10)
    lines = b.removeprefix("[FUNC] ").split("\n")
    assert "[ALERT]" in lines and not {f"line{i}" for i in range(7, 14)} & set(lines)
    assert {"line6", "line14"} <= set(lines)


def test_clip_of_a_long_text_matches_clipping_the_whole_text():
    text = "x = 1\n" * 5000
    out = inputs.clip(text, 100)
    assert text.startswith(out) and inputs.n_tokens(out) == 100


def test_fits_rejects_an_alert_too_long_for_the_model():
    assert inputs.fits("rule: r | lang: Python | m [ALERT] x = 1")
    assert not inputs.fits("rule: r | lang: Python | m [ALERT] " + "x = 1\n" * 400)


def test_cve_ids_are_masked_in_the_v3_diff():
    diff = "@@ -40,2 +40,2 @@\n-x\n+y\n@@ -80,2 +80,2 @@\n-x  # CVE-2024-28861\n+y\n"
    _, b = inputs.pair("V3", "r", "Python", "m", ctx(), diff, "", 4, 4)
    assert "CVE-2024-28861" not in b and "CVE-ID" in b


def test_file_diff_picks_the_section_of_one_file():
    commit = ("diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -1 +1 @@\n-a\n+b\n"
              "diff --git a/y.py b/y.py\n--- a/y.py\n+++ b/y.py\n@@ -2 +2 @@\n-c\n+d\n")
    assert inputs.file_diff(commit, "y.py") == "@@ -2 +2 @@\n-c\n+d\n"
    assert inputs.file_diff("@@ -1 +1 @@\n-a\n+b\n", "x.py") == "@@ -1 +1 @@\n-a\n+b\n"


def test_build_inputs_handles_empty_and_missing_file():
    req = {"commit": {"repo": "o/n", "sha": "s", "message": "m"}, "diff": "", "alerts": [], "files": {}}
    assert inputs.build_inputs(req) == []
    req["alerts"] = [{"alert_id": "a1", "rule_id": "r", "file": "f.py", "start_line": 1, "end_line": 1,
                      "severity": "ERROR", "message": "x", "language": "python"}]
    out = inputs.build_inputs(req)
    assert out[0]["alert_id"] == "a1" and out[0]["text_a"].startswith("rule: r | lang: Python | x [ALERT] ")
