from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import pytest

ML_ROOT = Path(__file__).resolve().parents[1]
if str(ML_ROOT) not in sys.path:
    sys.path.insert(0, str(ML_ROOT))

from eval import latency


def reqs(sizes):
    return [{"hash": f"h{i}", "alerts": [{}] * n, "changed_lines": c} for i, (n, c) in enumerate(sizes)]


def test_bench_rows_warmup_and_cold_start():
    calls = []
    r = reqs([(1, 10), (3, 20), (7, 600)])
    df, cold = latency.bench(r, lambda q: calls.append(q["hash"]) or q, lambda p: None, warmup=5, passes=2)
    assert len(df) == 3 * 2 and sorted(df["pass"].unique()) == [1, 2]
    assert df.groupby("pass").hash.apply(list).tolist() == [["h0", "h1", "h2"]] * 2
    assert calls == ["h0", "h1", "h2"] + ["h0", "h1", "h2"] * 2
    assert cold > 0 and (df.t_total == df.t_build + df.t_model).all()


def test_stats_and_bins_on_fixed_timings():
    rows = [{"hash": f"h{i}", "pass": p, "n_alerts": n, "changed_lines": 10, "t_build": 0.0, "t_model": t, "t_total": t}
            for p, scale in ((1, 1.0), (2, 2.0)) for i, (n, t) in enumerate([(1, 1), (2, 2), (5, 3), (6, 4), (20, 5), (21, 6)])
            for t in [t * scale]]
    df = pd.DataFrame(rows)
    s = latency.stats(df)
    assert s["n_commits"] == 6
    assert s["per_pass"][1]["median"] == 3.5 and s["per_pass"][2]["median"] == 7.0
    assert s["median_mean"] == pytest.approx(5.25) and s["median_sd"] == pytest.approx(2.4749, abs=1e-3)
    assert s["per_pass"][1]["p95"] == pytest.approx(5.75)
    b = latency.bins(df, [1, 5, 20])
    assert list(b) == ["1", "2-5", "6-20", ">20"]
    assert [v["n_commits"] for v in b.values()] == [1, 2, 2, 1]
    assert b["2-5"]["median"] == pytest.approx(3.5)
