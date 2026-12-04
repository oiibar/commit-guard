from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ML_ROOT = Path(__file__).resolve().parents[1]
if str(ML_ROOT) not in sys.path:
    sys.path.insert(0, str(ML_ROOT))

from eval import phase8_report as pr


def test_latency_md_shows_fake_numbers(tmp_path):
    pass_stats = {str(i): {"median": m, "p95": 20.0, "p99": 30.0} for i, m in ((1, 2.0), (2, 2.1), (3, 1.5))}
    block = {"n_commits": 4, "per_pass": pass_stats, "median_mean": 1.987, "median_sd": 0.3, "p95_mean": 20.0, "p95_sd": 0.0}
    summary = {"all": block, "typical": block, "typical_max_changed_lines": 500,
               "by_alert_bin": {"1": {"n_commits": 2, "median": 0.5, "p95": 0.6}, ">20": {"n_commits": 2, "median": 9.0, "p95": 40.0}},
               "cold_start_s": 3.21, "model_load_s": 5.0, "share": {"build": 0.01, "model": 0.99}, "budget_median_s": 4,
               "median_within_budget": True, "nfr": {"median_s": 10, "p95_s": 30, "median_ok": True, "p95_ok": True},
               "pass_median_rel_spread": 0.2, "hardware": {"cpu": "fake cpu"}, "semgrep": "not measured", "b3_m": "none"}
    (tmp_path / "latency_summary.json").write_text(json.dumps(summary))
    pd.DataFrame({"n_alerts": [1, 1, 25, 30], "t_total": [0.5, 0.6, 10.0, 40.0]}).to_csv(tmp_path / "latency.csv", index=False)
    cfg = {"evaluation": {"latency": {"alert_bins": [1, 5, 20]}}}
    md = pr.latency_md(tmp_path, cfg)
    assert "1.99 s" in md and "fake cpu" in md and "Pass 3 was faster" in md and "50.0%" in md and "20.0%" in md


def test_val_stats_counts_unique_scores(tmp_path):
    (tmp_path / "scores").mkdir()
    for seed, scores in ((1, [0.1, 0.1, 0.1, 0.2]), (2, [0.1, 0.2, 0.3, 0.4])):
        pd.DataFrame({"score": np.array(scores)}).to_parquet(tmp_path / "scores" / f"V3_final_seed{seed}_val.parquet")
    st = pr.val_stats(tmp_path, "V3", [1, 2])
    assert st["unique"].tolist() == [2, 4] and st["max"].tolist() == [0.2, 0.4]
