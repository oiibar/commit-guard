from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "labeling"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import labels
from labels import changed_old_lines, crosscheck, label

SINGLE = "@@ -3,3 +3,2 @@\n a\n-b\n c\n"
ADDED = "@@ -10,2 +10,3 @@\n x\n+new\n y\n"
MULTI = "@@ -1,3 +1,2 @@\n a\n-b\n c\n@@ -20,3 +19,4 @@\n p\n q\n+ins\n r\n"


def test_single_deleted_line():
    d, _ = changed_old_lines(SINGLE)
    assert d == {4}
    assert label((4, 4), d, set()) == "TP"
    assert label((9, 9), d, set()) == "FP"


def test_added_only_margin():
    d, ins = changed_old_lines(ADDED)
    assert d == set() and ins == {11}
    assert label((14, 14), d, ins) == "AMBIGUOUS"
    assert label((15, 15), d, ins) == "FP"
    assert label((8, 8), d, ins) == "AMBIGUOUS"
    assert label((7, 7), d, ins) == "FP"


def test_multi_hunk_numbering():
    d, ins = changed_old_lines(MULTI)
    assert d == {2}
    assert ins == {22}


def test_range_overlapping_deleted_is_tp_far_is_fp():
    d, _ = changed_old_lines(SINGLE)
    assert label((1, 6), d, set()) == "TP"
    assert label((100, 120), d, set()) == "FP"


def test_no_newline_old_and_new_side():
    old = "@@ -1,2 +1,2 @@\n a\n-b\n\\ No newline at end of file\n+c\n\\ No newline at end of file\n"
    d, ins = changed_old_lines(old)
    assert d == {2} and ins == {3}


def test_hunk_without_counts():
    d, ins = changed_old_lines("@@ -5 +5 @@\n-a\n+b\n")
    assert d == {5} and ins == {6}


def test_pure_insertion_zero_old_count():
    d, ins = changed_old_lines("@@ -10,0 +11,2 @@\n+a\n+b\n")
    assert d == set() and ins == {11}


def test_deleted_line_starting_with_dashes():
    d, _ = changed_old_lines("@@ -1,2 +1,1 @@\n--- x\n y\n")
    assert d == {1}


def test_crlf_lines():
    d, _ = changed_old_lines("@@ -1,3 +1,3 @@\r\n a\r\n-b\r\n+c\r\n d\r\n")
    assert d == {2}


def test_formfeed_in_code_does_not_shift():
    d, _ = changed_old_lines("@@ -1,3 +1,2 @@\n a\x0cb\n-c\n d\n")
    assert d == {2}


def test_blank_stripped_context_line_counts():
    d, _ = changed_old_lines("@@ -1,3 +1,2 @@\n\n-b\n c\n")
    assert d == {2}


def _files():
    return pd.DataFrame({
        "file_change_id": [1, 2],
        "diff": [SINGLE, MULTI],
        "diff_parsed": [str({"added": [], "deleted": [(4, "b")]}),
                        str({"added": [], "deleted": [(99, "z")]})],
    })


def test_crosscheck_counts_mismatches():
    r = crosscheck(_files(), n=2, seed=1)
    assert (r["n"], r["mismatches"], r["rate"], r["examples"]) == (2, 1, 0.5, [2])


def test_main_end_to_end(tmp_path):
    f = _files()
    f["hash"] = ["h1", "h2"]
    f["repo_url"] = ["r1", "r2"]
    f["programming_language"] = ["PHP", "Python"]
    f["cwe_ids"] = ["CWE-89;CWE-1", None]
    f["code_before"] = ["a\nb\nc\nd\n" + "x" * 1001 + "\n", "short\n"]
    f.to_parquet(tmp_path / "files_clean.parquet")
    a = pd.DataFrame({  # alert 4 would be TP but its range touches a minified (>1000 char) line
        "alert_id": [1, 2, 3, 4], "file_change_id": [1, 1, 2, 1],
        "rule_id": ["r"] * 4, "path": ["a.php"] * 4,
        "start_line": [4, 9, 22, 4], "end_line": [4, 9, 22, 5],
        "start_col": [1] * 4, "end_col": [2] * 4,
        "severity": ["ERROR"] * 4, "message": ["m"] * 4,
        "cwe_rule": ["CWE-89", "", "", ""],
    })
    a.to_parquet(tmp_path / "alerts_raw.parquet")
    labels.main([], interim=tmp_path)
    out = pd.read_parquet(tmp_path / "alerts_labeled.parquet")
    assert list(out.columns) == ["alert_id", "file_change_id", "hash", "repo_url", "language",
                                 "rule_id", "path", "start_line", "end_line", "severity",
                                 "message", "cwe_rule", "cwe_cve", "cwe_match", "label", "label_spec"]
    assert list(out.label) == ["TP", "FP", "AMBIGUOUS"]
    assert list(out.label_spec) == ["TP", "FP", "FP"]
    assert list(out.cwe_match) == [True, False, False]
    st = json.loads((tmp_path / "labeling_stats.json").read_text())
    assert st["ceiling"]["overall"]["commits_with_tp"] == 1
    assert st["ceiling"]["overall"]["commits_total"] == 2
    assert "crosscheck_all" in st and "crosscheck_sample" in st
    assert st["n_alerts_raw"] == 4 and st["n_alerts"] == 3
    assert st["long_line_dropped"] == {"alerts": 1, "files": 1, "label": {"TP": 1}, "per_language": {"PHP": 1}}
    dropped = pd.read_csv(tmp_path / "alerts_dropped.csv")
    assert dropped.alert_id.tolist() == [4] and dropped.reason.tolist() == ["long_line>1000"]


def test_ceiling_per_language_counts_only_that_languages_tp():
    files = pd.DataFrame({"hash": ["h1", "h1"], "programming_language": ["PHP", "Python"],
                          "cwe_ids": ["CWE-79", "CWE-79"]})
    tp = pd.DataFrame({"hash": ["h1"], "language": ["Python"]})
    c = labels._ceiling(files, tp)
    assert c["per_language"]["PHP"]["commits_with_tp"] == 0
    assert c["per_language"]["Python"]["commits_with_tp"] == 1
    assert c["per_cwe_top15"]["CWE-79"]["ceiling"] == 1.0


def test_cwes_parses_semgrep_style_text():
    assert labels._cwes("CWE-89: Improper Neutralization;CWE-943: x") == {"CWE-89", "CWE-943"}
    assert labels._cwes(None) == set()
