import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import model
from model import build_request, classify, dummy_predict, risk_level, unified_diff

COMMIT = {
    "sha": "abc123",
    "commit": {"message": "Fix SQL injection in login"},
    "files": [
        {"filename": "app/db.py", "status": "modified", "patch": "@@ -1 +1 @@\n-a\n+b"},
        {"filename": "logo.png", "status": "added"},  # no patch -> not in the diff
    ],
}
ALERTS = [
    {"alert_id": "a1", "rule_id": "python.x", "file": "app/db.py", "start_line": 1, "end_line": 1,
     "severity": "WARNING", "message": "m", "language": "python"},
    {"alert_id": "a2", "rule_id": "python.y", "file": "app/db.py", "start_line": 1, "end_line": 1,
     "severity": "ERROR", "message": "m", "language": "python"},
]


def test_unified_diff_has_git_headers_for_files_with_patch():
    assert unified_diff(COMMIT) == "diff --git a/app/db.py b/app/db.py\n--- a/app/db.py\n+++ b/app/db.py\n@@ -1 +1 @@\n-a\n+b"


def test_build_request_follows_the_contract():
    request = build_request("o/n", COMMIT, ALERTS, {"app/db.py": b"b\n"})
    assert request["commit"] == {"repo": "o/n", "sha": "abc123", "message": "Fix SQL injection in login"}
    assert request["alerts"] == ALERTS
    assert request["files"] == {"app/db.py": "b\n"}


def test_dummy_keeps_every_alert():
    response = dummy_predict({"alerts": ALERTS})
    assert response["model_version"] == "dummy-0.1"
    assert [p["label"] for p in response["predictions"]] == ["TP", "TP"]


def test_classify_adds_label_and_confidence(monkeypatch):
    monkeypatch.setattr(model, "predict", dummy_predict)
    alerts, version, threshold = classify({"alerts": ALERTS})
    assert alerts[0]["label"] == "TP" and alerts[0]["confidence"] == 1.0
    assert version == "dummy-0.1" and threshold == 0.5


def test_classify_refuses_a_wrong_model_answer(monkeypatch):
    monkeypatch.setattr(model, "predict", lambda r: {"model_version": "x", "threshold": 0.5, "predictions": []})
    with pytest.raises(RuntimeError):
        classify({"alerts": ALERTS})


def test_risk_level():
    tp_error = {"label": "TP", "severity": "ERROR"}
    tp_warning = {"label": "TP", "severity": "WARNING"}
    fp_error = {"label": "FP", "severity": "ERROR"}  # false alarm: does not count
    assert risk_level([tp_warning, tp_error]) == "High"
    assert risk_level([tp_warning, fp_error]) == "Medium"
    assert risk_level([fp_error]) == "Low"
    assert risk_level([]) == "Low"
