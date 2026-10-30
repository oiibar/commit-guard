"""Run Semgrep on pre-fix code and label each alert as TP or FP.

Labelling rule (see docs/evaluation-plan.md):
    an alert raised on the pre-fix version of a file is a TRUE POSITIVE if its
    line range overlaps a line that the fix commit changed; otherwise FALSE POSITIVE.

Usage:
    python -m src.ml.data.label_alerts --files data/interim/files.parquet \
        --rules semgrep-rules/python --out data/processed/alerts.parquet
"""
import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src" / "backend"))
from diff_parser import deleted_lines, insertion_points  # noqa: E402


def changed_old_lines(patch, use_insertions=True):
    """Set of pre-fix line numbers touched by the fix."""
    lines = set(deleted_lines(patch))
    if use_insertions:
        lines |= set(insertion_points(patch))
    return lines


def label_alert(start_line, end_line, changed, window=0):
    """Return 1 (TP) if [start-window, end+window] overlaps a changed line, else 0 (FP)."""
    for ln in range(start_line - window, end_line + window + 1):
        if ln in changed:
            return 1
    return 0


def run_semgrep(code_dir, rules, timeout_s=30):
    """Run Semgrep on a directory and return the list of raw results (dicts)."""
    cmd = ["semgrep", "scan", "--config", str(rules), "--json", "--quiet",
           "--metrics=off", "--timeout", str(timeout_s), str(code_dir)]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode not in (0, 1):  # 1 = findings present
        raise RuntimeError(f"semgrep failed ({proc.returncode}): {proc.stderr[:500]}")
    return json.loads(proc.stdout).get("results", [])


def alerts_for_file(row, rules, timeout_s=30, window=0, use_insertions=True):
    """Write one pre-fix file to a temp dir, scan it, and return labelled alert rows."""
    out = []
    suffix = Path(row["filename"]).suffix or ".txt"
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / f"before{suffix}"
        path.write_text(row["code_before"], encoding="utf-8", errors="replace")
        results = run_semgrep(tmp, rules, timeout_s)
    changed = changed_old_lines(row["diff"], use_insertions)
    for i, r in enumerate(results):
        start, end = r["start"]["line"], r["end"]["line"]
        extra = r.get("extra", {})
        out.append({
            "alert_id": f'{row["file_change_id"]}_{i}',
            "file_change_id": row["file_change_id"],
            "hash": row["hash"],
            "repo_url": row["repo_url"],
            "cve_id": row.get("cve_id"),
            "filename": row["filename"],
            "language": row.get("programming_language"),
            "rule_id": r.get("check_id"),
            "severity": extra.get("severity"),
            "message": extra.get("message"),
            "start_line": start,
            "end_line": end,
            "code_line": extra.get("lines", ""),
            "commit_msg": row.get("msg", ""),
            "commit_date": row.get("committer_date"),
            "label": label_alert(start, end, changed, window),
        })
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--files", required=True)
    ap.add_argument("--rules", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--window", type=int, default=0)
    ap.add_argument("--no-insertions", action="store_true")
    ap.add_argument("--limit", type=int, default=None)
    args = ap.parse_args()

    files = pd.read_parquet(args.files)
    if args.limit and args.limit < len(files):
        # random (seeded) sample so the pilot covers many projects, not only the oldest CVEs
        files = files.sample(n=args.limit, random_state=20)
    rows, failed = [], 0
    for n, (_, row) in enumerate(files.iterrows(), 1):
        try:
            rows += alerts_for_file(row, args.rules, args.timeout, args.window,
                                    not args.no_insertions)
        except Exception as e:  # keep going, but count failures for the report
            failed += 1
            print(f"[skip] {row['file_change_id']}: {e}", file=sys.stderr)
        if n % 50 == 0:
            print(f"{n}/{len(files)} files, {len(rows)} alerts", file=sys.stderr)
    alerts = pd.DataFrame(rows)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    alerts.to_parquet(args.out, index=False)
    tp = int(alerts["label"].sum()) if len(alerts) else 0
    print(json.dumps({"files_scanned": len(files), "files_failed": failed,
                      "alerts": len(alerts), "tp": tp, "fp": len(alerts) - tp}, indent=2))


if __name__ == "__main__":
    main()
