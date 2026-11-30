import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[1]
ML_PREDICT = SRC / "ml" / "predict.py"  # Aibar's real model (planned)


def unified_diff(commit):
    # the GitHub patches joined into one diff, in the format the ML side reads (inputs.file_diff)
    parts = []
    for f in commit.get("files", []):
        if f.get("patch"):
            path = f["filename"]
            parts.append(f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n{f['patch']}")
    return "\n".join(parts)


def build_request(repo, commit, alerts, texts):
    # one request per commit, as in the ML/backend contract (section 3)
    return {
        "commit": {"repo": repo, "sha": commit["sha"], "message": commit["commit"]["message"]},
        "diff": unified_diff(commit),
        "alerts": alerts,
        "files": {path: data.decode("utf-8", errors="replace") for path, data in texts.items()},
    }


def dummy_predict(request):
    # stand-in until the real model is ready = baseline B1 "accept all": every alert is real
    return {
        "model_version": "dummy-0.1",
        "threshold": 0.5,
        "predictions": [{"alert_id": a["alert_id"], "label": "TP", "confidence": 1.0} for a in request["alerts"]],
    }


def load_predict():
    # when src/ml/predict.py exists, use Aibar's model; until then the dummy
    if ML_PREDICT.exists():
        if str(SRC) not in sys.path:
            sys.path.insert(0, str(SRC))
        from ml.predict import predict
        return predict
    return dummy_predict


predict = load_predict()  # loaded once when the server starts, not for every request


def classify(request):
    # ask the model and add "label" and "confidence" to every alert
    response = predict(request)
    predictions = response["predictions"]
    ids = [a["alert_id"] for a in request["alerts"]]
    if [p["alert_id"] for p in predictions] != ids:
        raise RuntimeError("model must answer once per alert, in the same order")  # contract rule
    alerts = []
    for alert, p in zip(request["alerts"], predictions):
        alerts.append({**alert, "label": p["label"], "confidence": p["confidence"]})
    return alerts, response["model_version"], response["threshold"]


def risk_level(alerts):
    # only alerts the model kept as real (TP) count; the worst severity decides
    severities = {a["severity"] for a in alerts if a["label"] == "TP"}
    if "ERROR" in severities:
        return "High"
    if "WARNING" in severities:
        return "Medium"
    return "Low"
