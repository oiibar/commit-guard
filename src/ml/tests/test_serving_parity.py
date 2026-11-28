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
