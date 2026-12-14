from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import pytest

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "features"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import inputs
import utils

INTERIM, PROCESSED = utils.ml_path("data", "interim"), utils.ml_path("data", "processed")


@pytest.mark.parametrize("variant", ["V1", "V3"])
def test_backend_request_gives_the_training_strings(variant):
    path = PROCESSED / f"inputs_{variant}.parquet"
    if not path.exists():
        pytest.skip("inputs not built")
    train = pd.read_parquet(path).sample(20, random_state=0)
    alerts = pd.read_parquet(INTERIM / "alerts_labeled.parquet", columns=inputs.ALERT_COLS[:-1]
                             ).set_index("alert_id").loc[train.alert_id]
    files = pd.read_parquet(INTERIM / "files_clean.parquet", columns=["file_change_id", "code_before", "diff", "msg"],
                            filters=[("file_change_id", "in", list(set(alerts.file_change_id)))]
                            ).set_index("file_change_id")
    for (aid, a), t in zip(alerts.iterrows(), train.itertuples()):
        f = files.loc[a.file_change_id]
        request = {
            "commit": {"repo": "o/n", "sha": "s", "message": f.msg},
            "diff": f"diff --git a/{a.path} b/{a.path}\n--- a/{a.path}\n+++ b/{a.path}\n{f['diff']}",
            "alerts": [{"alert_id": str(aid), "rule_id": a.rule_id, "file": a.path, "start_line": int(a.start_line),
                        "end_line": int(a.end_line), "severity": "ERROR", "message": a.message,
                        "language": a.language.lower()}],
            "files": {a.path: f.code_before},
        }
        out = inputs.build_inputs(request, variant)[0]
        assert (out["text_a"], out["text_b"]) == (t.text_a, t.text_b), aid


def test_predict_builds_the_training_b3_features():
    if not (INTERIM / "alerts_labeled.parquet").exists() or not (ML_ROOT / "artifacts" / "b3_m.json").exists():
        pytest.skip("data or exported model missing")
    import handmade
    import predict

    df = handmade.load(INTERIM, PROCESSED, ("train", "val", "test"))
    x = handmade.features(df, df.split == "train", "M")
    alerts = pd.read_parquet(INTERIM / "alerts_labeled.parquet", columns=inputs.ALERT_COLS[:-1] + ["severity", "cwe_rule"])
    fcs = sorted(set(df.file_change_id[df.split == "test"]))[:10]
    files = pd.read_parquet(INTERIM / "files_clean.parquet", columns=["file_change_id", "code_before", "diff", "msg"],
                            filters=[("file_change_id", "in", fcs)]).set_index("file_change_id")
    for fc in fcs:
        f, a = files.loc[fc], alerts[alerts.file_change_id == fc]
        path = a.path.iloc[0]
        request = {
            "commit": {"repo": "o/n", "sha": "s", "message": f.msg},
            "diff": f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n{f['diff']}",
            "alerts": [{"alert_id": r.alert_id, "rule_id": r.rule_id, "file": r.path, "start_line": int(r.start_line),
                        "end_line": int(r.end_line), "severity": r.severity, "message": r.message,
                        "language": r.language.lower(), "cwe": r.cwe_rule} for r in a.itertuples()],
            "files": {path: f.code_before},
        }
        got = predict.features(request).set_index(a.alert_id.to_numpy())
        ids = [i for i in got.index if i in set(df.alert_id)]
        want = x.set_index(df.alert_id.to_numpy()).loc[ids]
        # files_in_commit: training counts every file of the CVEfixes commit, the request only the files it sends
        pd.testing.assert_frame_equal(got.loc[ids].drop(columns="files_in_commit"),
                                      want.drop(columns="files_in_commit"), check_dtype=False)
        out = predict.predict(request)
        assert [p["alert_id"] for p in out["predictions"]] == list(a.alert_id)
        assert all(p["label"] == ("TP" if p["confidence"] >= out["threshold"] else "FP") for p in out["predictions"])
    assert predict.predict({"alerts": []})["predictions"] == []
