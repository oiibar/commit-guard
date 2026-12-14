# Connecting the backend to the ML model

For backend developers. This page shows how the backend calls the ML model, what to send, what comes back, and how to check that it works.

The final model is **B3-M**, an XGBoost classifier on 31 handmade features (setting M: the commit message has CVE/CWE ids masked). For every Semgrep alert it returns a score: how likely it is that the alert is real (TP) and not a false alarm (FP).

## In short

```python
from ml.predict import predict      # src/ml/predict.py, loads the model once on import

response = predict(request)         # one call per commit, request format below
for p in response["predictions"]:   # same order as request["alerts"]
    print(p["alert_id"], p["label"], p["confidence"])
```

`src/backend/model.py` already does this. When `src/ml/predict.py` exists it is used automatically, otherwise the backend falls back to the dummy model (`dummy-0.1`, every alert is TP). No backend code change is needed to switch.

## Setup

From the repository root:

```bash
pip install -r src/backend/requirements.txt   # includes xgboost, pandas, scikit-learn, tree-sitter
```

The model files are committed, so the backend needs no ML data and no training:

| File | What it is |
|---|---|
| `src/ml/predict.py` | `predict(request)`, the only function the backend calls |
| `src/ml/artifacts/b3_m.json` | The XGBoost model (about 70 KB) |
| `src/ml/artifacts/b3_m_meta.json` | `model_version`, decision `threshold`, per-rule TP rates and category lists learned on train |

Check that the backend uses the real model:

```bash
cd src/backend
python -c "import model; print(model.predict.__module__)"   # ml.predict  (dummy -> model)
```

## Request

One request per commit. `model.build_request(repo, commit, alerts, texts)` builds it from what `/analyze` already has.

```json
{
  "commit": {"repo": "owner/name", "sha": "abc123", "message": "Fix SQL injection in login"},
  "diff": "diff --git a/app/db.py b/app/db.py\n--- a/app/db.py\n+++ b/app/db.py\n@@ -10,7 +10,7 @@ ...",
  "alerts": [
    {
      "alert_id": "a1",
      "rule_id": "python.lang.security.audit.formatted-sql-query.formatted-sql-query",
      "file": "app/db.py",
      "start_line": 42,
      "end_line": 42,
      "severity": "ERROR",
      "message": "Possible SQL injection",
      "language": "python",
      "cwe": ["CWE-89: Improper Neutralization of Special Elements used in an SQL Command"]
    }
  ],
  "files": {"app/db.py": "<full file text after the commit>"}
}
```

| Field | Required | Used by the model for |
|---|---|---|
| `commit.message` | yes | Message length and words such as `fix`, `security`, `xss` (CVE/CWE ids are masked first) |
| `diff` | yes | Per-file part (found by `diff --git a/<file> b/<file>`): number of hunks, added and deleted lines. Number of `diff --git` sections = files in the commit |
| `alerts[].alert_id` | yes | Only to match the answer. Must be unique in the request |
| `alerts[].rule_id` | yes | The strongest feature: the TP rate of this rule on train. Must be the clean rule id (`scanner.clean_rule_id`), same as in training |
| `alerts[].file` | yes | Test file or not, path depth, file extension. Must be the same path as in `diff` and `files` |
| `alerts[].start_line`, `end_line` | yes | Alert span, position in the file, enclosing function |
| `alerts[].severity` | yes | `INFO`, `WARNING` or `ERROR` |
| `alerts[].language` | yes | `python`, `php`, `javascript`, `typescript` or `java` (any case) |
| `alerts[].cwe` | no | First `CWE-<n>` of the rule: Semgrep's `extra.metadata.cwe`, string or list. `scanner.py` already sends it. Missing = `none` |
| `alerts[].message` | yes | Not used by XGBoost, kept for the contract |
| `files` | no | Code around the alert (words like `eval`, `exec`, `query`, `input`), enclosing function (tree-sitter), number of lines in the file |

Alerts of the same file and rule are counted together (`alerts_in_file`, `same_rule_in_file`), so send **all** alerts of the commit in one request, not one request per alert.

If a file text is missing from `files`, the model still answers, using the diff, the message and the rule. The answer is less accurate.

## Response

```json
{
  "model_version": "b3-m-xgb-seed54",
  "threshold": 0.1688,
  "predictions": [
    {"alert_id": "a1", "label": "TP", "confidence": 0.398}
  ]
}
```

| Field | Meaning |
|---|---|
| `model_version` | `b3-m-xgb-seed54`. Store it with the result |
| `threshold` | `label` is `TP` when `confidence >= threshold` |
| `predictions[].label` | `TP` = real alert, show it. `FP` = likely false alarm |
| `predictions[].confidence` | Score from 0 to 1 that the alert is real |

Rules:

- One prediction per alert, same order, same `alert_id`. `model.classify` checks this and raises otherwise
- No alerts -> `predictions` is `[]`, no error
- The threshold is low (about 0.17) on purpose. It was chosen on the validation set to keep recall at least 0.97: the model may let some false alarms through, but should almost never hide a real alert. Do not compare `confidence` to 0.5
- `confidence` is a ranking score, not a calibrated probability. Use it to sort alerts, not as "40% sure"

The risk level (Low / Medium / High) is computed by the backend from the `TP` alerts (`model.risk_level`), not by the ML side.

## Errors

`predict` raises a normal Python exception on a malformed request (for example a missing `rule_id`). `main.py` turns only `RuntimeError` into HTTP 500, anything else becomes FastAPI's default 500. To return a clear message for every model error, catch `Exception` around `classify` in `main.py`.

If `src/ml/artifacts/` is missing, `import ml.predict` fails when the server starts, not on the first request.

## Speed

The model loads once, when `model.py` is imported (about 0.04 s). Measured on CPU over the test commits (`docs/06_ml/06_evaluation/latency.md`): median 58 ms per commit, p95 184 ms, about 16 ms per alert, mostly tree-sitter context extraction. GitHub and Semgrep take most of the `/analyze` time. `timings.model_s` in the `/analyze` answer shows the model part.

## Testing

```bash
pytest src/backend/tests                                   # backend unit tests (need the ML packages installed, since model.py imports ml.predict)
pytest src/ml/tests/test_serving_parity.py -k b3           # predict() builds the same features as training (needs the ML data)
```

Quick manual call without GitHub or Semgrep:

```bash
cd src/backend
python -c "
import model
req = {'commit': {'message': 'fix sql injection'}, 'diff': '',
       'alerts': [{'alert_id': 'a1', 'rule_id': 'python.lang.security.audit.formatted-sql-query.formatted-sql-query',
                   'file': 'app/db.py', 'start_line': 2, 'end_line': 2, 'severity': 'WARNING',
                   'message': 'sql', 'language': 'python'}],
       'files': {'app/db.py': 'def q(c, uid):\n    c.execute(\"SELECT * FROM u WHERE id=%s\" % uid)\n'}}
print(model.predict(req))"
```

## Updating the model

The ML side re-exports with:

```bash
python src/ml/models/export_b3.py
```

It retrains B3-M with the frozen parameters, checks that the scores match the saved test scores exactly, and overwrites the two files in `src/ml/artifacts/`. Restart the server to load them. The backend code does not change.

## Known limits

- The model only filters Semgrep alerts. It cannot find vulnerabilities Semgrep missed
- Supported languages: Python, PHP, JavaScript, TypeScript, Java (`scanner.files_to_scan` already keeps only these)
- Training used the file **before** the fix (CVEfixes). The backend sends the file **after** the commit. The features are the same, but the code they see is different, so scores on live commits can differ from the thesis numbers
- `files_in_commit` counts only files that have a patch in the diff. In training it counted every file of the commit
- A rule never seen in training gets the average train TP rate (about 0.074)
