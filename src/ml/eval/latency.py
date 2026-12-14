from __future__ import annotations

import argparse
import json
import os
import platform
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "features"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import utils

STAGE = "[eval/latency]"
CFG = utils.load_config()
L = CFG["evaluation"]["latency"]
NFR = {"median_s": 10, "p95_s": 30}


def log(msg: str) -> None:
    print(f"{STAGE} {msg}", flush=True)


def load_requests(interim: Path, processed: Path, variant: str) -> list[dict]:
    split = pd.read_parquet(processed / f"inputs_{variant}.parquet", columns=["alert_id", "split"])
    test = set(split.alert_id[split.split == "test"])
    alerts = pd.read_parquet(interim / "alerts_labeled.parquet",
                             columns=["alert_id", "file_change_id", "hash", "rule_id", "language", "message", "path",
                                      "start_line", "end_line"])
    alerts = alerts[alerts.alert_id.isin(test)]
    files = pd.read_parquet(interim / "files_clean.parquet",
                            columns=["file_change_id", "hash", "code_before", "diff", "msg", "new_path", "old_path"],
                            filters=[("hash", "in", sorted(set(alerts.hash)))])
    path = alerts.drop_duplicates("file_change_id").set_index("file_change_id").path
    files["path"] = files.file_change_id.map(path).fillna(files.new_path).fillna(files.old_path)
    by_hash = {h: g for h, g in files.groupby("hash")}
    requests = []
    for h, g in alerts.groupby("hash", sort=True):
        f = by_hash[h]
        requests.append({
            "hash": h,
            "commit": {"repo": "o/n", "sha": h, "message": f.msg.iloc[0]},
            "diff": "".join(f"diff --git a/{r.path} b/{r.path}\n--- a/{r.path}\n+++ b/{r.path}\n{r.diff}\n"
                            for r in f.itertuples()),
            "alerts": [{"alert_id": str(r.alert_id), "rule_id": r.rule_id, "file": r.path, "start_line": int(r.start_line),
                        "end_line": int(r.end_line), "severity": "ERROR", "message": r.message,
                        "language": r.language.lower()} for r in g.itertuples()],
            "files": {r.path: r.code_before for r in f.itertuples()},
            "changed_lines": sum(1 for r in f.itertuples() for ln in r.diff.split("\n")
                                 if ln[:1] in ("+", "-") and ln[:3] not in ("+++", "---")),
        })
    return requests


def timed(fn, *args):
    t = time.perf_counter()
    out = fn(*args)
    return out, time.perf_counter() - t


def measure(req: dict, build, infer) -> tuple[float, float]:
    pairs, t_build = timed(build, req)
    _, t_model = timed(infer, pairs)
    return t_build, t_model


def bench(requests: list[dict], build, infer, warmup: int, passes: int) -> tuple[pd.DataFrame, float]:
    t_build, t_model = measure(requests[0], build, infer)
    cold = t_build + t_model
    log(f"cold start {cold:.2f} s")
    for r in requests[1:1 + warmup]:
        measure(r, build, infer)
    rows = []
    for p in range(1, passes + 1):
        start = time.time()
        for i, r in enumerate(requests):
            tb, tm = measure(r, build, infer)
            rows.append({"hash": r["hash"], "pass": p, "n_alerts": len(r["alerts"]), "changed_lines": r["changed_lines"],
                         "t_build": tb, "t_model": tm, "t_total": tb + tm})
            if (i + 1) % 100 == 0:
                log(f"pass {p}: {i + 1}/{len(requests)} commits, {time.time() - start:.0f} s")
        log(f"pass {p} done in {time.time() - start:.0f} s")
    return pd.DataFrame(rows), cold


def stats(df: pd.DataFrame) -> dict:
    per = df.groupby("pass").t_total.agg(median="median", p95=lambda s: s.quantile(.95), p99=lambda s: s.quantile(.99))
    out = {"n_commits": int(df.hash.nunique()), "per_pass": {int(k): {c: float(v) for c, v in r.items()}
                                                              for k, r in per.iterrows()}}
    for c in ("median", "p95"):
        out[f"{c}_mean"], out[f"{c}_sd"] = float(per[c].mean()), float(per[c].std(ddof=1)) if len(per) > 1 else 0.0
    return out


def bin_labels(edges: list[int]) -> list[str]:
    return [str(edges[0]) if i == 0 else f"{edges[i - 1] + 1}-{edges[i]}" if i < len(edges) else f">{edges[-1]}"
            for i in range(len(edges) + 1)]


def bins(df: pd.DataFrame, edges: list[int]) -> dict:
    b = pd.cut(df.n_alerts, [0, *edges, np.inf], labels=bin_labels(edges))
    return {k: {"n_commits": int(g.hash.nunique()), "median": float(g.t_total.median()),
                "p95": float(g.t_total.quantile(.95))} for k, g in df.groupby(b, observed=True)}


def hardware(threads: int) -> dict:
    import torch
    import transformers
    cpu = platform.processor()
    if sys.platform == "win32":
        try:
            import winreg
            cpu = winreg.QueryValueEx(winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                                     r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"),
                                      "ProcessorNameString")[0].strip()
        except OSError:
            pass
    try:
        import psutil
        ram = round(psutil.virtual_memory().total / 2**30, 1)
    except ImportError:
        ram = None
    return {"cpu": cpu, "logical_cores": os.cpu_count(), "ram_gb": ram, "os": platform.platform(),
            "python": platform.python_version(), "torch": torch.__version__, "transformers": transformers.__version__,
            "threads": threads}


def summarize(df: pd.DataFrame, cold: float, load_s: float, hw: dict) -> dict:
    typical = df[df.changed_lines <= L["typical_max_changed_lines"]]
    allc = stats(df)
    med = allc["per_pass"]
    spread = [v["median"] for v in med.values()]
    return {
        "all": allc, "typical": stats(typical),
        "typical_max_changed_lines": L["typical_max_changed_lines"],
        "by_alert_bin": bins(df, L["alert_bins"]),
        "cold_start_s": cold, "model_load_s": load_s,
        "share": {"build": float(df.t_build.sum() / df.t_total.sum()), "model": float(df.t_model.sum() / df.t_total.sum())},
        "budget_median_s": L["budget_median_s"],
        "median_within_budget": allc["median_mean"] <= L["budget_median_s"],
        "nfr": {**NFR, "median_ok": allc["median_mean"] <= NFR["median_s"], "p95_ok": allc["p95_mean"] <= NFR["p95_s"]},
        "pass_median_rel_spread": float((max(spread) - min(spread)) / np.mean(spread)),
        "hardware": hw,
        "semgrep": "not measured: CLI present (1.183.0) but no benchmark wired",
        "b3_m": "not measured: no serving path yet",
    }


def main(argv=None, interim: Path | None = None, processed: Path | None = None, results: Path | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    results = results or utils.ml_path(CFG["paths"]["results"])
    ap.add_argument("--model-dir", type=Path, default=results / "models" / "V3_final_seed54")
    ap.add_argument("--limit", type=int, help="first N commits, for a dry run")
    ap.add_argument("--passes", type=int, default=L["passes"])
    a = ap.parse_args(argv)
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer
    import inputs
    from models.train_codebert import prob
    torch.set_num_threads(L["threads"])
    start = time.perf_counter()
    tok = AutoTokenizer.from_pretrained(a.model_dir)
    model = AutoModelForSequenceClassification.from_pretrained(a.model_dir).eval()
    load_s = time.perf_counter() - start
    requests = load_requests(interim or utils.data_dir("interim", CFG), processed or utils.data_dir("processed", CFG),
                             L["variant"])
    if a.limit:
        requests = requests[:a.limit]
    log(f"{len(requests)} test commits, {sum(len(r['alerts']) for r in requests)} alerts, model load {load_s:.1f} s")

    def build(req):
        return inputs.build_inputs(req, L["variant"])

    def infer(pairs):
        scores = []
        with torch.inference_mode():
            for i in range(0, len(pairs), L["batch"]):
                chunk = pairs[i:i + L["batch"]]
                enc = tok([x["text_a"] for x in chunk], [x["text_b"] for x in chunk], truncation="longest_first",
                          max_length=CFG["model"]["max_len"], padding=True, return_tensors="pt")
                scores.append(prob(model(**enc).logits))
        return np.concatenate(scores)

    df, cold = bench(requests, build, infer, L["warmup"], a.passes)
    results.mkdir(parents=True, exist_ok=True)
    df.to_csv(results / "latency.csv", index=False)
    summary = summarize(df, cold, load_s, hardware(L["threads"]))
    old = results / "latency_summary.json"
    if old.exists():  # keep the B3-M block written by eval/latency_b3.py
        prev = json.loads(old.read_text(encoding="utf-8")).get("b3_m")
        if isinstance(prev, dict):
            summary["b3_m"] = prev
    (results / "latency_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8", newline="\n")
    log(f"median {summary['all']['median_mean']:.2f} s, p95 {summary['all']['p95_mean']:.2f} s, "
        f"pass spread {summary['pass_median_rel_spread']:.1%}")


if __name__ == "__main__":
    main()
