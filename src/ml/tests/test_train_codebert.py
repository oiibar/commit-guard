from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "models"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import train_codebert as tc
import utils

PROCESSED = utils.ml_path("data", "processed")


def v2_toy() -> tuple[pd.DataFrame, list[str]]:
    rows, commits = [], []
    for i in range(12):
        split = "train" if i < 8 else "val"
        commits.append(f"c{i // 2}")
        rows.append({"alert_id": i, "split": split, "label": "TP" if i % 3 == 0 else "FP", "text_a": f"a{i}",
                     "text_b": f"[FUNC] func{i} [DIFF] diff of c{i // 2} [MSG] msg of c{i // 2}"})
    return pd.DataFrame(rows), commits


def test_class_weights_soften_the_ratio():
    y = np.array([0] * 9 + [1])
    assert tc.class_weights(y, 0.5).tolist() == pytest.approx([1.0, 3.0])
    assert tc.class_weights(y, 1).tolist() == pytest.approx([1.0, 9.0])
    assert tc.class_weights(y, 0).tolist() == pytest.approx([1.0, 1.0])


def test_dataset_maps_labels_and_tokenizes_pairs():
    from transformers import AutoTokenizer
    tok = AutoTokenizer.from_pretrained(utils.load_config()["model"]["name"])
    df, _ = v2_toy()
    ds = tc.Pairs(df, tok, 32)
    assert len(ds) == len(df)
    item = ds[0]
    assert item["labels"] == 1 and ds[1]["labels"] == 0
    assert set(item) >= {"input_ids", "attention_mask", "labels"}
    assert tok.sep_token_id in item["input_ids"] and len(item["input_ids"]) <= 32


def test_control_keeps_func_and_swaps_commit_within_split():
    df, commits = v2_toy()
    out = tc.control(df, commits, seed=20)
    assert out.alert_id.tolist() == df.alert_id.tolist() and out.label.tolist() == df.label.tolist()
    for i, r in out.iterrows():
        func, ctx = r.text_b.split(" [DIFF] ")
        assert func == f"[FUNC] func{i}"
        donor = ctx.split("diff of ")[1].split(" ")[0]
        assert donor != commits[i]
        assert df.split[[c == donor for c in commits]].iloc[0] == r.split
    assert out.text_b.tolist() == tc.control(df, commits, seed=20).text_b.tolist()


def test_control_refuses_a_split_with_one_commit():
    df, _ = v2_toy()
    with pytest.raises(ValueError):
        tc.control(df, ["same"] * len(df), seed=20)


def test_balanced_limit_keeps_both_classes_per_split():
    df, _ = v2_toy()
    sub = tc.subset(df, 4)
    assert sub.groupby(["split", "label"]).size().max() == 2
    assert set(sub.label) == {"TP", "FP"}


def test_selection_never_opens_test_scores(tmp_path):
    pd.DataFrame({"alert_id": [1], "y": [1], "score": [0.5]}).to_parquet(tmp_path / "V3_x_seed20_test.parquet")
    with pytest.raises(AssertionError):
        tc.read_val(tmp_path / "V3_x_seed20_test.parquet")


def test_tuning_table_reads_val_only(tmp_path):
    for lr, ap in ((1e-5, 0.3), (2e-5, 0.6)):
        name = f"V3_lr{lr:g}_cw0.5_len256_seed20"
        (tmp_path / f"{name}_meta.json").write_text(json.dumps(
            {"name": name, "lr": lr, "cw_power": 0.5, "max_len": 256, "seed": 20, "epochs_run": 3, "best_epoch": 2,
             "train_loss": [0.5, 0.3, 0.2], "train_pr_auc": 0.9}), encoding="utf-8")
        y = np.array([1, 0, 0, 1])
        pd.DataFrame({"alert_id": range(4), "y": y, "score": y * ap + 0.1}).to_parquet(tmp_path / f"{name}_val.parquet")
        pd.DataFrame({"alert_id": [9]}).to_parquet(tmp_path / f"{name}_test.parquet")
    table = tc.tuning_table(tmp_path)
    assert len(table) == 2 and set(table.columns) >= {"lr", "cw_power", "val_pr_auc", "train_pr_auc"}


def test_tiny_overfit_on_cpu(tmp_path):
    if not (PROCESSED / "inputs_V0.parquet").exists():
        pytest.skip("inputs not built")
    tc.main(["--variant", "V0", "--stage", "smoke", "--limit", "64", "--max-len", "64"], results=tmp_path)
    name = "V0_smoke_seed20"
    meta = json.loads((tmp_path / "scores" / f"{name}_meta.json").read_text(encoding="utf-8"))
    assert meta["train_loss"][-1] < 0.05
    val = pd.read_parquet(tmp_path / "scores" / f"{name}_val.parquet")
    ids = set(pd.read_parquet(PROCESSED / "inputs_V0.parquet", columns=["alert_id"]).alert_id)
    assert val.alert_id.is_unique and set(val.alert_id) <= ids and len(val) == 64
    assert not (tmp_path / "scores" / f"{name}_test.parquet").exists()
