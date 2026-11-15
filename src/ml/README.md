# ML Component

## Task

Given one Git commit and the Semgrep alerts on it, decide for each alert if it is a real finding (TP) or a false alarm (FP).

This is binary classification with one decision per alert. For each alert the model returns a label (TP / FP) and a confidence from 0 to 1. TP (a real vulnerability alert) is the positive class in all metrics.

Example: Semgrep raises 12 alerts on a commit. The model keeps 3 as TP and marks 9 as FP. The developer reviews only the 3.

Goal (FR-6, NFR-3): reduce Semgrep false positives while keeping recall.

## Why we need it

- SAST tools raise many alerts that are not real problems. In our interviews, 4 of 6 respondents gave an estimate, and they rated only about 10-30% of automated alerts as important
- Triage takes 10-30 minutes per alert, so teams skip, postpone or silence alerts, and real findings slip through
- Scanners ignore the context of the change: the diff and the commit message

## Where the model sits in the pipeline

```
GitHub commit -> Semgrep alerts -> keep alerts on changed lines -> context -> ML model -> risk level and findings
```

| Part | Owner |
|---|---|
| GitHub fetch, diff, Semgrep run, risk level, API | Backend |
| Dataset, labeling, model, baselines, evaluation, `predict` | ML |

## Scope and limitations

All recall figures in this thesis are measured on alerts that Semgrep raised, so Semgrep's recall is the ceiling.

- The model only filters Semgrep findings. It cannot find new vulnerabilities
- Labels come from a heuristic and are approximate
- Out of scope: dependency (SCA) alerts, secret detection, webhooks and CI scanning

## Data (Phase 2, done)

Dataset: CVEfixes v1.0.8 (Zenodo record 13118970, md5 of zip `4586a358977acfa4c60b1a2cdd096221`), dataset version `v1`. Raw copy: `data/raw/CVEfixes.db`.

Raw and cleaned data are not committed to Git (`data/raw/`, `interim/`, `processed/` are in `.gitignore`). The pipeline scripts in `data/` are tracked. Run them from the repo root in this order:

| stage | script | writes |
|---|---|---|
| acquire | `data/download_cvefixes.py` | `data/raw/CVEfixes.db`, `data/interim/download_manifest.json` |
| preprocess 1 | `data/build_base_table.py` | `data/interim/base_table.parquet`, `schema_report.txt` |
| preprocess 2 | `data/scope_filters.py` | `files_scoped.parquet`, `counts_waterfall.csv`, `dropped_log.csv` |
| preprocess 3 | `data/clean.py` | `files_clean.parquet`, `jaccard_pairs.csv`, `data_scope.md` (the tables below) |
| explore | `notebooks/01_explore_cvefixes.ipynb`, `02_cleaning_report.ipynb` | `docs/figures/*.png`, `takeaways.json` |

- Settings: `configs/main.yaml`. Helpers: `utils.py`. Tests: `tests/` (`pytest src/ml/tests`)
- Every dropped row is logged in `data/interim/dropped_log.csv` (id, stage, reason). The scripts assert that kept + dropped == original

### Chosen languages

PHP, Python, JavaScript, TypeScript, Java

### Filters and cleaning, in order

| stage | commits | files | projects | what |
|---|---|---|---|---|
| F0_raw | 11185 | 51342 | 3850 | all file_change rows |
| F1_modify | 11154 | 37639 | 3833 | change_type != ModificationType.MODIFY |
| F2_code_before | 11154 | 37636 | 3833 | empty code_before |
| F3_semgrep_lang | 10466 | 30914 | 3600 | language not supported by Semgrep |
| F3b_chosen_lang | 5296 | 18007 | 2353 | language not in chosen set ['PHP', 'Python', 'JavaScript', 'TypeScript', 'Java'] |
| F4_size | 5288 | 17911 | 2347 | code_before > 1048576 bytes |
| F5_vendored | 5276 | 17563 | 2342 | path matches ['.min.js', 'node_modules/', 'vendor/', 'third_party/'] |
| F6_files_per_commit | 5160 | 13198 | 2302 | commit touches > 30 files |
| G1_exact_dup | 5160 | 12722 | 2302 | duplicate (repo_url, hash, filename) |
| G2_fork_dup | 5160 | 12722 | 2302 | same hash+filename via another fork |
| G3a_same_hash | 5153 | 12684 | 2300 | identical whitespace-normalised code_before |
| G3b_jaccard | 4708 | 11284 | 2297 | token-set Jaccard > 0.9 within language (lowest id kept) |
| G4_no_diff | 4708 | 11284 | 2297 | missing diff |
| G4_binary | 4708 | 11284 | 2297 | code_before looks binary |
| G4_not_utf8 | 4708 | 11284 | 2297 | code_before not representable as UTF-8 |

### Why these filters

- `MODIFY` only: ADD/DELETE/RENAME have no vulnerable 'before' version to scan
- Non-empty `code_before`: Semgrep scans the pre-fix file
- Semgrep languages: Python, JavaScript, TypeScript, Java, PHP, Go, C, C++, C#, Ruby, Kotlin, Scala, Rust, Swift
- File <= 1048576 bytes; vendored/minified paths ['.min.js', 'node_modules/', 'vendor/', 'third_party/'] dropped
- Commits touching > 30 files dropped (in mass changes an 'alert on a changed line' label means nothing)
- Per-project cap 10%: flagged only, NOT applied
- Fork rule: `most_stars_then_alphabetical` (6 rows re-pointed)
- Near-duplicates: SHA1 of whitespace-normalised code, then token-set Jaccard > 0.9 within a language (955 clusters; MinHash LSH for 5 languages, brute force for 0)

### Final counts

**4708 commits, 11284 files, 2297 projects**

| language | files | commits | projects |
|---|---|---|---|
| PHP | 4753 | 2094 | 785 |
| Python | 1945 | 920 | 506 |
| JavaScript | 1822 | 1057 | 742 |
| Java | 1407 | 503 | 283 |
| TypeScript | 1357 | 624 | 427 |

### License and citation

Data license: CC BY 4.0.

Bhandari, Naseer, Moonen. CVEfixes: Automated Collection of Vulnerabilities and Their Fixes from Open-Source Software. PROMISE 2021. DOI 10.1145/3475960.3475985. Dataset DOI 10.5281/zenodo.4476563

## Labeling

1. Take the code of the commit before the vulnerability fix
2. Run Semgrep on it with a fixed rule set
3. An alert on a line changed by the fix is TP. Every other alert is FP

| Problem | Effect |
|---|---|
| The fix also changes lines for unrelated reasons (refactoring, formatting) | A false alarm gets label TP |
| A real vulnerability exists elsewhere in the file but was not part of this fix | A real alert gets label FP |


- Review about 100 random alerts by hand and report how often the heuristic label matches the manual one
- Report label noise as a limitation in the thesis

## Split and leakage

- Split: project-based (planned default 70 / 15 / 15, seed 20, see `configs/main.yaml`) or time-based. Never random
- The same project, CVE or fork must not appear in two sets
- Hyperparameters and the decision threshold are tuned on the validation set only. The test set is used once, for the final numbers
- Report the number of projects, commits and alerts in each set

Leakage: the model input must not contain anything that reveals the label. The label is "the alert is on a line changed by the fix", so the input must not mark which lines the fix changed.

## Systems compared

| ID | System | Description |
|---|---|---|
| B1 | Raw Semgrep | Accepts all alerts |
| B2 | Semgrep + rule | Simple rule, for example ignore alerts in test files |
| B3 | XGBoost | Hand-made features (rule, file type, location, diff size) |
| Proposed | Semgrep + CodeBERT | Fine-tuned CodeBERT with commit context |
| Ablation | CodeBERT without context | Same model with the alert code only, to show whether context helps |

## Metrics

All metrics are computed per alert on the test set. TP is the positive class.

| | TP | FP |
|---|---|---|
| Model keeps the alert | TP: real alert kept | FP: false alarm still shown |
| Model hides the alert | FN: real alert lost | TN: false alarm removed |

| Metric | Formula | Meaning |
|---|---|---|
| Recall | TP / (TP + FN) | Of all real alerts, how many the model keeps |
| Precision | TP / (TP + FP) | Of the alerts shown, how many are real |
| F1 | 2PR / (P + R), where P = precision, R = recall | Balance of precision and recall |
| FPR (False Positive Rate) | FP / (FP + TN) | Of all false alarms, how many are still shown. Main metric for the project goal |
| MCC | (TP·TN − FP·FN) / sqrt((TP+FP)(TP+FN)(TN+FP)(TN+FN)) | From −1 to +1, reliable on imbalanced data |
| PR-AUC | Area under the precision-recall curve | Quality over all thresholds |
| Latency | Time to analyze one commit | Median and 95th percentile |

B1 accepts every alert, so by definition Recall = 1.0 and FPR = 1.0.

### Success criteria (targets, nothing is measured yet)

| Criterion | Formula | Target |
|---|---|---|
| FP reduction | (FPR(B1) − FPR) / FPR(B1) | at least 0.30, so FPR(model) is at most 0.70 |
| Recall drop | Recall(B1) − Recall | at most 0.05, so Recall(model) is at least 0.95 |
| Median latency | median of per-commit time | at most 10 s |
| 95th percentile latency | 95th percentile of per-commit time | at most 30 s |
| Reproducibility | - | fixed seeds, 3-5 runs as mean ± SD, versioned data |

### Decision threshold

- The model gives a confidence between 0 and 1. An alert is kept if its confidence is at least the threshold (default 0.5)
- The threshold is chosen on the validation set, for example the highest threshold that keeps recall at least 0.95
- It is then fixed and applied once to the test set

### Latency

- Measured per commit, from receiving the alerts and context to returning the predictions
- Report model time, Semgrep time and the total separately
- Only commits with up to 500 changed lines count for the target

### Reporting rules

- Same test set and same Semgrep rules for every system
- 3-5 runs with fixed seeds (planned: 54, 67, 20, 89, 44). Report mean ± SD
- Table columns: Recall, Precision, F1, FPR, MCC, PR-AUC, median and p95 latency
- Rows: B1, B2, B3, CodeBERT without context, CodeBERT with context
- Optional: bootstrap 95% confidence intervals over the test alerts, since seeds only capture training variance

## ML interface

Contract between the backend and the ML component. The backend sends one request per commit and gets one prediction per alert.

| Step | Owner |
|---|---|
| Fetch commit, diff and message from GitHub | Backend |
| Run Semgrep, keep alerts on changed lines | Backend |
| Send request in the format below | Backend |
| Build the model input from the request, classify each alert | ML |
| Compute the commit risk level (Low / Medium / High) and store results | Backend |

The ML component returns only a label and a confidence per alert. The backend computes the risk level.

### Request

```json
{
  "commit": {"repo": "owner/name", "sha": "abc123", "message": "Fix SQL injection in login"},
  "diff": "@@ -10,7 +10,7 @@ ...",
  "alerts": [
    {
      "alert_id": "a1",
      "rule_id": "python.lang.security...",
      "file": "app/db.py",
      "start_line": 42,
      "end_line": 42,
      "severity": "ERROR",
      "message": "...",
      "language": "python"
    }
  ],
  "files": {"app/db.py": "<full file text after change>"}
}
```

| Field | Type | Description |
|---|---|---|
| `commit.repo` | string | `owner/name` |
| `commit.sha` | string | Commit SHA |
| `commit.message` | string | Full commit message |
| `diff` | string | Unified diff text of the commit |
| `alerts` | list | Semgrep alerts to classify. Can be empty |
| `alerts[].alert_id` | string | Unique inside the request |
| `alerts[].rule_id` | string | Semgrep rule id |
| `alerts[].file` | string | Path relative to the repo root, same as in the diff |
| `alerts[].start_line`, `end_line` | int | Lines of the alert, starting from 1 |
| `alerts[].severity` | string | Semgrep severity (INFO, WARNING, ERROR) |
| `alerts[].message` | string | Semgrep message |
| `alerts[].language` | string | For example `python` |
| `files` | object | File path to file text. The backend may send only the needed parts instead of full files |

### Response

Same order and same `alert_id` values as in the request.

```json
{
  "model_version": "dummy-0.1",
  "threshold": 0.5,
  "predictions": [
    {"alert_id": "a1", "label": "TP", "confidence": 0.87}
  ]
}
```

| Field | Type | Description |
|---|---|---|
| `model_version` | string | Which model answered, for example `dummy-0.1`, later `codebert-ctx-<date>` |
| `threshold` | float | Decision threshold used |
| `predictions[].label` | `"TP"` or `"FP"` | `TP` = real alert, keep it. `FP` = false alarm |
| `predictions[].confidence` | float 0 to 1 | The model's score that the alert is real. `label` is `TP` when it is at least `threshold` |

An `FP` alert has a low confidence (for example 0.12). To show how sure the model is of an FP label, the interface can use `1 - confidence`.

### Rules

- One prediction per alert, same order, same `alert_id`
- A request with no alerts gets an empty `predictions` list (no error)
- If the file text of an alert is missing, the model still answers using the diff and the commit message
- The model never changes or drops alerts silently. The backend does the filtering, using `label`

### How the backend calls it

The model runs inside the backend process (both are Python). Planned function in `src/ml/predict.py`, loaded once at server start:

```python
def predict(request: dict) -> dict:
```

### Performance and privacy

- Target for one commit with up to 500 changed lines: median up to 10 s, 95th percentile up to 30 s, including GitHub fetch and Semgrep. The model's share is set after the first latency measurement
- The model runs on our own server. Code and tokens are never sent to a third-party service or written to logs (NFR-2)