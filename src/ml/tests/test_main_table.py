from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "eval", ML_ROOT / "baselines", ML_ROOT / "labeling"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import main_table as mt
import rules
import utils
from eval.metrics import evaluate, pick_threshold

N = {"train": 40, "val": 120, "test": 160}


def config() -> dict:
    cfg = copy.deepcopy(utils.load_config())
    cfg["seeds"] = [1, 2, 3]
    cfg["evaluation"].update(cb_seeds=[4, 5], bootstrap_n=40)
    return cfg


def make_frame(rng) -> pd.DataFrame:
    split = np.repeat(list(N), list(N.values()))
    n = len(split)
    return pd.DataFrame({"alert_id": np.arange(n) + 1000, "split": split, "y": (rng.random(n) < 0.3).astype(int),
                         "path": np.where(rng.random(n) < 0.1, "tests/test_a.py", "src/a.py"), "diff": "",
                         "start_line": 1, "end_line": 1, "code_lines": rng.integers(10, 2000, n),
                         "repo_url": [f"r{i % 4}" for i in range(n)], "language": np.where(np.arange(n) % 2, "PHP", "Python"),
                         "tok_len": rng.integers(50, 600, n)})


def build(root: Path) -> tuple[pd.DataFrame, dict]:
    rng = np.random.default_rng(0)
    cfg, frame = config(), make_frame(rng)
    scores = root / "scores"
    scores.mkdir(parents=True)
    split = {s: frame[frame.split == s].sort_values("alert_id") for s in ("val", "test")}
    b3 = {"systems": {}, "file_size": {"test": {"pr_auc_smaller_file_first": 0.3}}}
    for name, (stem, seeds) in mt.scored_systems(cfg).items():
        runs = []
        for seed in seeds:
            d = {s: pd.DataFrame({"alert_id": split[s].alert_id.values, "y": split[s].y.values,
                                  "score": (split[s].y.values * 0.4 + rng.random(len(split[s]))).astype("float32")})
                 for s in split}
            for s in d:
                d[s].sample(frac=1, random_state=seed).to_parquet(scores / f"{stem}_seed{seed}_{s}.parquet")
            t = pick_threshold(d["val"].y, d["val"].score, cfg["b3"]["min_recall"])
            runs.append({"seed": seed, **{s: {**evaluate(d[s].y, (d[s].score >= t).astype(int), d[s].score),
                                             "threshold": t} for s in d}})
        if name in mt.B3_SYSTEMS:
            b3["systems"][name] = {"runs": runs}
    base = {"sha256": {f"{s}_alert_ids": rules.ids_hash(split[s].alert_id) for s in split},
            "systems": {k: {s: evaluate(split[s].y, fn(split[s]), fn(split[s])) for s in split}
                        for k, fn in (("B1", rules.b1), ("B2", rules.b2))}}
    (root / cfg["baselines"]["results_file"]).write_text(json.dumps(base))
    (root / cfg["b3"]["results_file"]).write_text(json.dumps(b3))
    return frame, cfg


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    root = tmp_path_factory.mktemp("eval")
    frame, cfg = build(root)
    calls, real = [], mt.read_scores

    def spy(path):
        calls.append((path.stem, (root / "thresholds.json").exists()))
        return real(path)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(mt, "read_scores", spy)
        mt.main([], frame=frame, results=root, cfg=cfg)
    return root, cfg, calls


def test_test_scores_are_locked_until_thresholds_are_written_in_this_run(tmp_path):
    path = tmp_path / "X_seed1_test.parquet"
    pd.DataFrame({"alert_id": [1], "y": [1], "score": [0.5]}).to_parquet(path)
    (tmp_path / "thresholds.json").write_text("{}")
    mt.GATE["thresholds"] = None
    with pytest.raises(RuntimeError):
        mt.read_scores(path)
    mt.GATE["thresholds"] = tmp_path / "thresholds.json"
    assert len(mt.read_scores(path)) == 1
    mt.GATE["thresholds"] = None


def test_thresholds_come_from_val_and_are_written_before_any_test_read(run):
    root, cfg, calls = run
    first_test = next(i for i, (stem, _) in enumerate(calls) if stem.endswith("_test"))
    assert all(stem.endswith("_val") and not written for stem, written in calls[:first_test])
    assert all(stem.endswith("_test") and written for stem, written in calls[first_test:])
    thr = json.loads((root / "thresholds.json").read_text())["systems"]
    for name, (stem, seeds) in mt.scored_systems(cfg).items():
        for seed in seeds:
            v = pd.read_parquet(root / "scores" / f"{stem}_seed{seed}_val.parquet")
            assert thr[name][str(seed)]["threshold"] == pick_threshold(v.y, v.score, cfg["b3"]["min_recall"])
            assert thr[name][str(seed)]["val_recall"] >= cfg["b3"]["min_recall"]


def test_b1_rows_keep_everything(run):
    t = pd.read_csv(run[0] / "main_table.csv")
    b1 = t[t.system == "B1"]
    assert len(b1) == 2 and (b1.recall_mean == 1).all() and (b1.fpr_mean == 1).all() and (b1.recall_sd == 0).all()
    assert set(t.system[t.upper_bound]) == {"CB-V2", "B3-A", "B4"}


def test_bootstrap_has_one_row_per_system_and_metric(run):
    root, cfg, _ = run
    b = pd.read_csv(root / "bootstrap.csv")
    assert len(b) == 11 * len(mt.BOOT) and b.groupby("system").size().eq(len(mt.BOOT)).all()
    assert (b.n_boot == cfg["evaluation"]["bootstrap_n"]).all()
    ok = b.dropna(subset=["ci_low"])
    assert set(b.system) - set(ok.system) == set() and (b.system[b.ci_low.isna()] == "B4").all()
    assert (ok.ci_low <= ok["median"]).all() and (ok["median"] <= ok.ci_high).all()


def test_row_matches_recomputation_from_its_confusion_matrix(run):
    root, cfg, _ = run
    seeds = pd.read_csv(root / "main_table_seeds.csv")
    r = seeds[(seeds.system == "CB-V3") & (seeds.seed == 5) & (seeds.split == "test")].iloc[0]
    v = pd.read_parquet(root / "scores" / "V3_final_seed5_test.parquet")
    pred = v.score >= r.threshold
    tp, fp = int((pred & (v.y == 1)).sum()), int((pred & (v.y == 0)).sum())
    fn, tn = int(v.y.sum()) - tp, int((v.y == 0).sum()) - fp
    assert (r.tp, r.fp, r.tn, r.fn) == (tp, fp, tn, fn)
    rec, pre = tp / (tp + fn), tp / (tp + fp)
    mcc = (tp * tn - fp * fn) / np.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    assert r.recall == pytest.approx(rec) and r.precision == pytest.approx(pre)
    assert r.fpr == pytest.approx(fp / (fp + tn)) and r.f1 == pytest.approx(2 * pre * rec / (pre + rec))
    assert r.mcc == pytest.approx(mcc)
    m = pd.read_csv(root / "main_table.csv")
    row = m[(m.system == "CB-V3") & (m.split == "test")].iloc[0]
    v3 = seeds[(seeds.system == "CB-V3") & (seeds.split == "test")]
    assert row.recall_mean == pytest.approx(v3.recall.mean()) and row.n_seeds == 2


def test_verdict_ablation_and_slices(run):
    root = run[0]
    v = json.loads((root / "success_verdict.json").read_text())["systems"]
    assert set(v) == {"CB-V3", "B3-M"}
    assert v["B3-M"]["n_seeds"] == 3 and v["CB-V3"]["latency"]["median_s"] is None
    assert len(v["CB-V3"]["fpr_at_recall_0.95_test_operating_point"]["per_seed"]) == 2
    a = pd.read_csv(root / "ablation_context.csv")
    assert set(a.system) == set(mt.ABLATION) and len(a) == 2 * len(mt.ABLATION)
    s = pd.read_csv(root / "slices.csv")
    assert set(s.system) == set(mt.SLICED)
    assert {"language", "size_quintile", "token_bin", "repo_url"} == set(s.slice)
