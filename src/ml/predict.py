"""predict(request) for the backend: the final B3-M XGBoost model, request/response as in README "ML interface".

Needs src/ml/artifacts/b3_m.json and b3_m_meta.json, written by models/export_b3.py.
Features are built by the same code as in training (features/handmade.py, features/context.py).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd
import xgboost

ML_ROOT = Path(__file__).resolve().parent
for p in (ML_ROOT, ML_ROOT / "features", ML_ROOT / "labeling", ML_ROOT / "baselines"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import handmade
from context import extract
from inputs import LANG, file_diff

ARTIFACTS = ML_ROOT / "artifacts"
META = json.loads((ARTIFACTS / "b3_m_meta.json").read_text(encoding="utf-8"))
MODEL = xgboost.XGBClassifier()
MODEL.load_model(ARTIFACTS / "b3_m.json")


def cwe_text(cwe) -> str:
    # Semgrep metadata.cwe is a string or a list of strings; the feature keeps the first CWE-<n>
    return " ".join(map(str, cwe)) if isinstance(cwe, list) else str(cwe or "")


def features(request: dict) -> pd.DataFrame:
    diff, msg = request.get("diff", ""), request.get("commit", {}).get("message", "")
    files = request.get("files", {})
    rows = []
    for a in request["alerts"]:
        lang = LANG.get(a["language"].lower(), a["language"])
        code = files.get(a["file"]) or ""
        ctx = extract(code, lang, a["start_line"], a["end_line"], a["file"])
        fd = file_diff(diff, a["file"])
        lines = fd.split("\n")
        rows.append({"rule_id": a["rule_id"], "language": lang, "severity": a["severity"],
                     "cwe_rule": cwe_text(a.get("cwe")), "path": a["file"],
                     "start_line": a["start_line"], "end_line": a["end_line"],
                     "found": ctx.found, "start": ctx.start, "end": ctx.end, "alert_snippet": ctx.alert_snippet,
                     "code_lines": code.count("\n") + 1 if code else 0, "msg": msg,
                     "files_in_commit": max(1, diff.count("diff --git ")), "diff": fd,
                     "diff_added": sum(ln.startswith("+") for ln in lines),
                     "diff_deleted": sum(ln.startswith("-") for ln in lines)})
    df = pd.DataFrame(rows)
    df["alerts_in_file"] = df.groupby("path").rule_id.transform("size")
    df["same_rule_in_file"] = df.groupby(["path", "rule_id"]).rule_id.transform("size")
    rr = df.rule_id.map(META["rule_rates"]).fillna(META["prior"]).to_numpy()  # unseen rule -> train TP share
    return handmade.features(df, pd.Series(False, index=df.index), "M", rr=rr, cats=META["cats"])


def predict(request: dict) -> dict:
    out = {"model_version": META["model_version"], "threshold": META["threshold"], "predictions": []}
    if not request.get("alerts"):
        return out
    scores = MODEL.predict_proba(features(request))[:, 1]
    out["predictions"] = [{"alert_id": a["alert_id"], "label": "TP" if s >= META["threshold"] else "FP",
                           "confidence": round(float(s), 4)} for a, s in zip(request["alerts"], scores)]
    return out
