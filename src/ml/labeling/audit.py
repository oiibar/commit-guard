"""Audit of the heuristic labels: sample 100 alerts, merge LLM judgments, score error rate."""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from pathlib import Path

import pandas as pd

ML_ROOT = Path(__file__).resolve().parents[1]
for _p in (ML_ROOT, ML_ROOT / "labeling"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import utils
from semgrep_scan import lp

STAGE = "[labeling/audit]"
N_PER_LABEL = 50
CTX = 5
MAX_HUNK_LINES = 80
MAX_LINE = 400
JUDGMENTS = ["correct", "wrong", "unclear"]
COLS = ["audit_id", "alert_id", "language", "rule_id", "rule_message", "path", "start_line", "end_line",
        "cve_ids", "cwe_cve", "cwe_rule", "code_context", "fix_hunks", "rater_judgment", "notes",
        "llm_judgment", "llm_notes", "heuristic_label"]
HIDDEN = ["heuristic_label", "rater_judgment", "notes"]
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? ")


def log(msg: str) -> None:
    print(f"{STAGE} {msg}", flush=True)


# ---------- sampling ----------
def allocate(counts: dict[str, int], n: int) -> dict[str, int]:
    """Proportional allocation, largest remainder, >=1 per stratum when n allows, capped by availability."""
    total = sum(counts.values())
    n = min(n, total)
    q = {k: n * c / total for k, c in counts.items()}
    a = {k: min(counts[k], max(int(q[k]), 1 if n >= len(counts) else 0)) for k in counts}
    while sum(a.values()) < n:
        k = max((k for k in a if a[k] < counts[k]), key=lambda k: q[k] - a[k])
        a[k] += 1
    while sum(a.values()) > n:  # only after the >=1 floor overshoots
        k = max((k for k in a if a[k] > 1), key=lambda k: a[k] - q[k])
        a[k] -= 1
    return a


def draw(alerts: pd.DataFrame, seed: int) -> pd.DataFrame:
    parts = []
    for lab in ("TP", "FP"):
        sub = alerts[alerts.label == lab].sort_values("alert_id")
        alloc = allocate(sub.language.value_counts().to_dict(), N_PER_LABEL)
        parts += [sub[sub.language == k].sample(n=v, random_state=seed) for k, v in alloc.items() if v]
    return pd.concat(parts).sample(frac=1, random_state=seed).reset_index(drop=True)


# ---------- context ----------
def clip(line: str, col: int = 1) -> str:
    """Cut a long (minified) line to MAX_LINE chars centred on 1-based column col."""
    if len(line) <= MAX_LINE:
        return line
    lo = max(0, min(col - 1 - MAX_LINE // 2, len(line) - MAX_LINE))
    hi = lo + MAX_LINE
    return (f"[...{lo} chars]" if lo else "") + line[lo:hi] + (f"[...{len(line) - hi} chars]" if hi < len(line) else "")


def code_context(path: Path, start: int, end: int, col: int = 1) -> str:
    try:
        with open(lp(path), encoding="utf-8", errors="replace", newline="") as fh:
            lines = fh.read().split("\n")
    except OSError:
        return "[scan file unreadable]"
    lo, hi = max(1, start - CTX), min(len(lines), end + CTX)
    return "\n".join(f"{n:>5}{'>' if start <= n <= end else ' '}| {clip(lines[n - 1], col if n == start else 1)}"
                     for n in range(lo, hi + 1))


def fix_hunks(diff: str, start: int, end: int, col: int = 1) -> str:
    chunks = re.split(r"(?m)^(?=@@ )", diff or "")
    hunks = [c.rstrip("\n") for c in chunks if c.startswith("@@")]

    def dist(h: str) -> int:
        m = HUNK.match(h)
        s = int(m[1]); e = s + max(int(m[2] or 1) - 1, 0)
        return 0 if s <= end and start <= e else min(abs(s - end), abs(start - e))

    out: list[str] = []
    for h in sorted(hunks, key=dist):  # stable: ties keep file order
        room = MAX_HUNK_LINES - len(out)
        # shortcut: long diff lines are clipped around the alert column (+1 for the -/+ prefix), exact only for the alert line
        lines = [clip(x, col + 1) for x in h.split("\n")]
        if len(lines) > room:
            out += lines[:room] + ["[...truncated]"]
            break
        out += lines
    return "\n".join(out)


# ---------- stats ----------
def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float] | None:
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return c - h, c + h


def kappa(a: list[str], b: list[str]) -> float | None:
    n = len(a)
    if n == 0:
        return None
    po = sum(x == y for x, y in zip(a, b)) / n
    pe = sum((a.count(c) / n) * (b.count(c) / n) for c in JUDGMENTS)
    if pe == 1:
        return 1.0 if po == 1 else None
    return (po - pe) / (1 - pe)


def rate(judg: pd.Series) -> dict:
    j = judg[judg != ""]
    c, w, u = (int((j == x).sum()) for x in JUDGMENTS)
    return {"n": len(j), "correct": c, "wrong": w, "unclear": u,
            "error_rate": w / (c + w) if c + w else None, "ci95": wilson(w, c + w)}


def grouped(df: pd.DataFrame, col: str, jcol: str) -> dict:
    return {k: rate(g[jcol]) for k, g in df.groupby(col)}


def kappa_pair(df: pd.DataFrame, a: str, b: str) -> dict:
    both = df[(df[a] != "") & (df[b] != "")]
    return {"n": len(both), "kappa": kappa(both[a].tolist(), both[b].tolist())}


# ---------- commands ----------
def read_audit(path: Path) -> pd.DataFrame:
    df = pd.read_csv(path, dtype=str, keep_default_na=False, encoding="utf-8")
    for c in ("rater_judgment", "llm_judgment", "teammate_judgment"):
        if c in df:
            df[c] = df[c].str.strip().str.lower()
            bad = set(df[c]) - set(JUDGMENTS) - {""}
            assert not bad, f"invalid {c} values: {bad}"
    return df


def cmd_sample(cfg: dict, interim: Path, docs: Path) -> None:
    out = docs / "label_audit.csv"
    if out.exists() and (read_audit(out).rater_judgment != "").any():
        raise SystemExit(f"{out} already has rater judgments; refusing to overwrite")
    alerts = pd.read_parquet(interim / "alerts_labeled.parquet")
    files = pd.read_parquet(interim / "files_clean.parquet", columns=["file_change_id", "diff", "cve_ids"])
    f = files.set_index("file_change_id")
    s = draw(alerts, cfg["seeds"][0])
    cols = pd.read_parquet(interim / "alerts_raw.parquet", columns=["alert_id", "start_col"])
    s = s.merge(cols, on="alert_id", how="left", validate="one_to_one")
    s["audit_id"] = range(1, len(s) + 1)
    s["rule_message"] = s.message
    s["cve_ids"] = [f.cve_ids.get(i) or "" for i in s.file_change_id]
    s["code_context"] = [code_context(interim / "scan" / str(i) / p, a, b, c)
                         for i, p, a, b, c in zip(s.file_change_id, s.path, s.start_line, s.end_line, s.start_col)]
    s["fix_hunks"] = [fix_hunks(f["diff"].get(i) or "", a, b, c)
                      for i, a, b, c in zip(s.file_change_id, s.start_line, s.end_line, s.start_col)]
    for c in ("rater_judgment", "notes", "llm_judgment", "llm_notes"):
        s[c] = ""
    s["heuristic_label"] = s.label
    s = s[COLS]
    s.to_csv(out, index=False, encoding="utf-8")
    blind = s.drop(columns=HIDDEN)
    assert "heuristic_label" not in blind.columns and "label" not in blind.columns
    blind.to_csv(interim / "label_audit_blind.csv", index=False, encoding="utf-8")
    log(f"{len(s)} rows ({s.heuristic_label.value_counts().to_dict()}) -> {out}")


def cmd_merge_llm(interim: Path, docs: Path) -> None:
    out = docs / "label_audit.csv"
    df = read_audit(out)
    llm = pd.read_csv(interim / "label_audit_llm.csv", dtype=str, keep_default_na=False).set_index("audit_id")
    for c in ("llm_judgment", "llm_notes"):
        df[c] = [llm[c].get(i, old) for i, old in zip(df.audit_id, df[c])]
    df.to_csv(out, index=False, encoding="utf-8")
    log(f"merged {len(llm)} llm rows")


def cmd_score(interim: Path, docs: Path) -> None:
    df = read_audit(docs / "label_audit.csv")
    if (df.rater_judgment == "").all():
        raise SystemExit("waiting for rater judgments in docs/label_audit.csv")
    h = rate(df.rater_judgment)
    sc = {"rater": h, "by_label": grouped(df, "heuristic_label", "rater_judgment"),
          "by_language": grouped(df, "language", "rater_judgment"),
          "llm": rate(df.llm_judgment), "kappa_rater_llm": kappa_pair(df, "rater_judgment", "llm_judgment")}
    if "teammate_judgment" in df and (df.teammate_judgment != "").any():
        sc["kappa_rater_teammate"] = kappa_pair(df, "rater_judgment", "teammate_judgment")
    sc["flag_high_error"] = bool(h["error_rate"] is not None and h["error_rate"] > 0.30)
    sc["recommendation"] = ("error_rate > 0.30: discuss the CWE-match label with the supervisor"
                            if sc["flag_high_error"] else "")
    wrong = df[df.rater_judgment == "wrong"].head(3)
    sc["wrong_examples"] = [{"audit_id": r.audit_id, "rule_id": r.rule_id, "path": r.path,
                             "start_line": r.start_line, "note": r.notes} for r in wrong.itertuples()]
    (interim / "audit_scores.json").write_text(json.dumps(sc, indent=2), encoding="utf-8")
    ci = h["ci95"]
    log(f"rater: {h['wrong']} wrong / {h['correct'] + h['wrong']} judged (error {h['error_rate']:.1%}, "
        f"95% CI {ci[0]:.1%}-{ci[1]:.1%}), unclear {h['unclear']}")
    log(f"kappa rater-llm {sc['kappa_rater_llm']}; llm-only error rate {sc['llm']['error_rate']}")
    if sc["flag_high_error"]:
        log("WARNING " + sc["recommendation"])


def main(argv=None, interim: Path | None = None, docs: Path | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("cmd", choices=["sample", "merge-llm", "score"])
    args = ap.parse_args(argv)
    cfg = utils.load_config()
    interim = interim or utils.data_dir("interim", cfg)
    docs = docs or utils.docs_dir("02_labeling")
    if args.cmd == "sample":
        cmd_sample(cfg, interim, docs)
    elif args.cmd == "merge-llm":
        cmd_merge_llm(interim, docs)
    else:
        cmd_score(interim, docs)


if __name__ == "__main__":
    main()
