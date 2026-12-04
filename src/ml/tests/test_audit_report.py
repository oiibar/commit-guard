from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd
import pytest

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "labeling"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import audit
import report
import utils

DIFF = "@@ -3,2 +3,1 @@\n a\n-b\n@@ -40,2 +39,3 @@\n x\n+y\n z\n"


def make_fixture(root: Path, n_per_label: int = 60) -> tuple[Path, Path]:
    interim, docs = root / "interim", root / "docs"
    interim.mkdir(); docs.mkdir()
    (docs / "semgrep_setup.md").write_text("## Flags that matter\n--x\n", encoding="utf-8")
    rows, files = [], []
    for i in range(2 * n_per_label):
        lang = ["python", "php", "java"][i % 3]
        rows.append({"alert_id": i, "file_change_id": i, "hash": f"h{i % 20}", "repo_url": "r", "language": lang,
                     "rule_id": f"{lang}.rule{i % 4}", "path": "a/b.py", "start_line": 4, "end_line": 4,
                     "severity": "ERROR", "message": "msg", "cwe_rule": "CWE-79", "cwe_cve": "CWE-79",
                     "cwe_match": i % 2 == 0, "label": "TP" if i % 2 == 0 else "FP",
                     "label_spec": "TP" if i % 2 == 0 else "FP"})
        files.append({"file_change_id": i, "hash": f"h{i % 20}", "programming_language": lang, "diff": DIFF,
                      "code_before": "l1\nl2\nl3\nl4\nl5\n", "cve_ids": "CVE-1", "cwe_ids": "CWE-79"})
        d = interim / "scan" / str(i) / "a"
        d.mkdir(parents=True)
        (d / "b.py").write_text("l1\nl2\nl3\nl4\nl5\n", encoding="utf-8")
    pd.DataFrame(rows).to_parquet(interim / "alerts_labeled.parquet")
    pd.DataFrame({"alert_id": [r["alert_id"] for r in rows], "start_col": 1}).to_parquet(interim / "alerts_raw.parquet")
    pd.DataFrame(files).to_parquet(interim / "files_clean.parquet")
    lab = {"TP": n_per_label, "FP": n_per_label}
    pl = {k: {"label": {"TP": 1, "FP": 1}, "label_spec": {"TP": 1, "FP": 1}} for k in ("python", "php", "java")}
    ceil = {"commits_with_tp": 1, "commits_total": 2, "ceiling": 0.5}
    stats = {"n_alerts_raw": 2 * n_per_label + 1, "n_alerts": 2 * n_per_label, "label": lab,
             "long_line_dropped": {"alerts": 1, "files": 1, "label": {"TP": 1}, "per_language": {"php": 1}}, "label_spec": lab, "per_language": pl, "top_rules": {},
             "cwe_match_tp": 5, "ceiling": {"overall": ceil, "per_language": {k: ceil for k in pl},
                                            "per_cwe_top15": {"CWE-79": ceil}},
             "crosscheck_sample": {}, "crosscheck_all": {"n": 10, "mismatches": 0, "rate": 0.0, "examples": []}}
    (interim / "labeling_stats.json").write_text(json.dumps(stats))
    acc = {"with_alerts": 2 * n_per_label, "scanned_no_alerts": 0, "errored": 0, "not_targeted": 0,
           "total": 2 * n_per_label, "not_targeted_reasons": {}, "alerts": 2 * n_per_label, "duplicates_dropped": 0,
           "errored_with_alerts": 0, "error_rate_before_retry": 0.0, "error_rate_after_retry": 0.0}
    (interim / "scan_accounting.json").write_text(json.dumps(acc))
    (interim / "semgrep_rules_manifest.json").write_text(json.dumps(
        {"sha": "abc", "version": "1.0", "folders": {"python": {"files": 1, "rules": 2}}, "total_rules": 2}))
    pd.DataFrame(columns=audit.__dict__.get("x", []) or ["file_change_id", "path", "error_type", "level", "message",
                 "timeout_s", "resolved_on_retry"]).to_csv(interim / "semgrep_errors.csv", index=False)
    return interim, docs


def test_sample_balanced_deterministic_blind(tmp_path):
    interim, docs = make_fixture(tmp_path)
    audit.main(["sample"], interim=interim, docs=docs)
    a = pd.read_csv(docs / "label_audit.csv", dtype=str, keep_default_na=False)
    assert list(a.columns) == audit.COLS and len(a) == 100
    assert a.heuristic_label.value_counts().to_dict() == {"TP": 50, "FP": 50}
    assert a.audit_id.tolist() == [str(i) for i in range(1, 101)]
    assert "   4>| l4" in a.code_context[0] and "@@" in a.fix_hunks[0]
    blind = pd.read_csv(interim / "label_audit_blind.csv")
    assert not {"heuristic_label", "label", "rater_judgment", "notes"} & set(blind.columns)
    audit.main(["sample"], interim=interim, docs=docs)
    assert pd.read_csv(docs / "label_audit.csv", dtype=str).alert_id.tolist() == a.alert_id.tolist()


def test_sample_refuses_overwrite_with_rater_judgments(tmp_path):
    interim, docs = make_fixture(tmp_path)
    audit.main(["sample"], interim=interim, docs=docs)
    a = pd.read_csv(docs / "label_audit.csv", dtype=str, keep_default_na=False)
    a.loc[0, "rater_judgment"] = "correct"
    a.to_csv(docs / "label_audit.csv", index=False)
    with pytest.raises(SystemExit):
        audit.main(["sample"], interim=interim, docs=docs)


def test_allocate_min_one_and_total():
    assert audit.allocate({"a": 98, "b": 1, "c": 1}, 50) == {"a": 48, "b": 1, "c": 1}
    assert audit.allocate({"a": 3, "b": 2}, 50) == {"a": 3, "b": 2}


def test_clip_centres_on_column():
    line = "a" * 1000 + "EVAL" + "b" * 1000
    out = audit.clip(line, 1001)
    assert "EVAL" in out and out.startswith("[...") and out.endswith(" chars]")
    assert audit.clip("short", 50) == "short"
    assert audit.clip("x" * 500).startswith("x" * audit.MAX_LINE)


def test_fix_hunks_truncates():
    big = "@@ -1,100 +1,100 @@\n" + "\n".join(" x" for _ in range(100))
    out = audit.fix_hunks(big, 1, 1).split("\n")
    assert len(out) == 81 and out[-1] == "[...truncated]"
    near = audit.fix_hunks(DIFF, 40, 40)
    assert near.startswith("@@ -40")


def test_wilson_known():
    lo, hi = audit.wilson(10, 100)
    assert lo == pytest.approx(0.055, abs=0.002) and hi == pytest.approx(0.174, abs=0.002)
    assert audit.wilson(0, 0) is None


def test_kappa():
    a = ["correct", "wrong", "unclear", "correct"]
    assert audit.kappa(a, a) == 1.0
    # textbook 2x2: 20/5/10/15 -> po=0.7, pe=0.5, kappa=0.4
    x = ["correct"] * 25 + ["wrong"] * 25
    y = ["correct"] * 20 + ["wrong"] * 5 + ["correct"] * 10 + ["wrong"] * 15
    assert audit.kappa(x, y) == pytest.approx(0.4)


def test_score_waits_then_scores_and_report(tmp_path, monkeypatch):
    interim, docs = make_fixture(tmp_path)
    monkeypatch.setattr(utils, "docs_dir", lambda sub="": (tmp_path / "figs" / sub).resolve()
                        if (tmp_path / "figs" / sub).mkdir(parents=True, exist_ok=True) is None else None)
    audit.main(["sample"], interim=interim, docs=docs)
    with pytest.raises(SystemExit, match="waiting for rater judgments"):
        audit.main(["score"], interim=interim, docs=docs)

    report.main([], interim=interim, docs=docs)
    md = (docs / "labeling_report.md").read_text(encoding="utf-8")
    assert "Label audit pending: waiting for rater judgments in docs/label_audit.csv." in md
    assert report.CEILING_SENTENCE in md and "## Key findings" in md and len(md.splitlines()) <= 50
    assert (tmp_path / "figs" / "02_labeling" / "figures" / report.FIG17).exists()

    a = pd.read_csv(docs / "label_audit.csv", dtype=str, keep_default_na=False)
    a["rater_judgment"] = ["wrong"] * 10 + ["correct"] * 90
    a["notes"] = "n"
    a.to_csv(docs / "label_audit.csv", index=False)
    pd.DataFrame({"audit_id": a.audit_id, "llm_judgment": a.rater_judgment, "llm_notes": "x"}).to_csv(
        interim / "label_audit_llm.csv", index=False)
    audit.main(["merge-llm"], interim=interim, docs=docs)
    audit.main(["score"], interim=interim, docs=docs)
    sc = json.loads((interim / "audit_scores.json").read_text())
    assert sc["rater"]["error_rate"] == pytest.approx(0.1) and sc["kappa_rater_llm"]["kappa"] == 1.0
    assert not sc["flag_high_error"]

    report.main([], interim=interim, docs=docs)
    md = (docs / "labeling_report.md").read_text(encoding="utf-8")
    assert "10 of 100 audited labels are wrong (10.0%, 95% CI 5.5%-17.4%)" in md
    assert "kappa 1.00 (n=100)" in md
