import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ML_ROOT = Path(__file__).resolve().parents[1]
if str(ML_ROOT) not in sys.path:
    sys.path.insert(0, str(ML_ROOT))

from eval import error_analysis as ea

N = 200
THR = 0.5


def make_frame() -> pd.DataFrame:
    rng = np.random.default_rng(0)
    return pd.DataFrame({
        "alert_id": np.arange(N), "split": "test", "repo_url": [f"r{i % 4}" for i in range(N)],
        "language": ["py" if i % 2 else "js" for i in range(N)], "rule_id": [f"x{i % 3}" for i in range(N)],
        "path": "a.py", "start_line": 1, "end_line": 2, "message": "m", "cwe_rule": [f"CWE-{i % 5}" for i in range(N)],
        "text_b": "code", "code_lines": rng.integers(1, 500, N),
        "size_quintile": pd.cut(rng.integers(1, 500, N), 5, labels=ea.SIZE_BINS)})


def write_run(tmp_path, frame, seeds, stem, shift):
    rng = np.random.default_rng(shift)
    y = (np.arange(N) % 5 == 0).astype(int)
    for seed in seeds:
        s = np.clip(0.4 * y + rng.uniform(0, 0.8, N), 0, 1)
        pd.DataFrame({"alert_id": frame.alert_id, "y": y, "score": s}).to_parquet(
            tmp_path / "scores" / f"{stem}_seed{seed}_test.parquet")


def setup(tmp_path):
    (tmp_path / "scores").mkdir()
    frame = make_frame()
    write_run(tmp_path, frame, [54, 67], "B3-M", 1)
    write_run(tmp_path, frame, [54, 20], "V3_final", 2)
    thr = {n: {str(s): {"threshold": THR} for s in (54, 67, 20)} for n in ("B3-M", "CB-V3")}
    (tmp_path / "thresholds.json").write_text(json.dumps({"systems": thr}))
    cfg = {"seeds": [54, 67], "evaluation": {"cb_seeds": [54, 20], "bootstrap_seed": 7}, "paths": {"results": "x"}}
    return frame, cfg


def run(tmp_path):
    frame, cfg = setup(tmp_path)
    ea.main([], frame=frame, results=tmp_path, cfg=cfg)
    return frame, pd.read_csv


def test_outcome_definitions():
    y, s = np.array([1, 1, 0, 0]), np.array([0.2, 0.9, 0.9, 0.2])
    assert list(ea.outcome(y, s, 0.5)) == ["FN", "TP", "kept_FP", "hidden_FP"]
    assert list(ea.outcome(y, np.array([0.5, 0.5, 0.5, 0.5]), 0.5)) == ["TP", "TP", "kept_FP", "kept_FP"]


def test_counts_add_up_and_agreement_and_reliability(tmp_path):
    frame, read = run(tmp_path)
    out = tmp_path / "error_analysis"
    c = read(out / "counts.csv")
    for (system, by), d in c.groupby(["system", "group_by"]):
        for kind, n in d.groupby("kind").n.sum().items():
            assert n == c[(c.system == system) & (c.group_by == "rule_id") & (c.kind == kind)].n.sum()
        assert ((d.n / d.n_group_total - d.share).abs() < 1e-12).all()
    b = pd.read_parquet(tmp_path / "scores" / "B3-M_seed54_test.parquet")
    fn = c[(c.system == "B3-M") & (c.group_by == "language") & (c.kind == "FN")].n.sum()
    assert fn == ((b.y == 1) & (b.score < THR)).sum()
    kept = c[(c.system == "B3-M") & (c.group_by == "language") & (c.kind == "kept_FP")].n.sum()
    hidden = c[(c.system == "B3-M") & (c.group_by == "language") & (c.kind == "hidden_FP")].n.sum()
    assert kept + hidden == (b.y == 0).sum()

    a = read(out / "b3_vs_cb.csv")
    assert a[a.group_by == "all"].n.iloc[0] == N
    assert a[a.group_by == "y"].n.sum() == N and a[a.group_by == "language"].n.sum() == N
    cells = ["both_right", "b3_right_cb_wrong", "cb_right_b3_wrong", "both_wrong"]
    assert (a[cells].sum(axis=1) == a.n).all()

    r = read(out / "reliability.csv")
    for (system, scope, binning), d in r.groupby(["system", "scope", "binning"]):
        assert d.n.sum() == (N if scope.startswith("seed") else 2 * N)


def test_cases_are_deterministic_kept_fps(tmp_path):
    frame, cfg = setup(tmp_path)
    ea.main([], frame=frame, results=tmp_path, cfg=cfg)
    first = (tmp_path / "error_analysis" / "cases_to_read.csv").read_text()
    ea.main([], frame=frame, results=tmp_path, cfg=cfg)
    assert first == (tmp_path / "error_analysis" / "cases_to_read.csv").read_text()
    cases = pd.read_csv(tmp_path / "error_analysis" / "cases_to_read.csv")
    b = pd.read_parquet(tmp_path / "scores" / "B3-M_seed54_test.parquet").set_index("alert_id")
    fps = cases[cases.kind.str.startswith("kept_FP")]
    assert len(fps) == ea.N_FP_CASES and fps.alert_id.is_unique
    assert ((b.loc[fps.alert_id].y == 0) & (b.loc[fps.alert_id].score >= THR)).all()
    fns = pd.read_csv(tmp_path / "error_analysis" / "fn_union.csv")
    assert set(cases[cases.kind == "FN_union"].alert_id) == set(fns.alert_id)
    md = (tmp_path / "error_analysis" / "cases_to_read.md").read_text()
    assert md.count("cause: \n") == len(cases)
