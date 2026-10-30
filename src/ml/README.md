# ML Component

## Goal
Classify each Semgrep alert as true positive or false positive using commit context, to cut alert noise without losing real vulnerabilities.

## Scope and limitation
The model only filters what Semgrep found. It does not find new vulnerabilities, so system recall cannot exceed Semgrep's recall.

## Data
- CVEfixes
- Cleaning: remove duplicates and noisy labels

## Labeling
- Take code before the fix commit.
- Run Semgrep on it.
- Alert on a line changed by the fix -> TP. Other alerts -> FP.

## Split
Project-based or time-based (not random).

## Model input/output
- Input: alert(rule, file, line), diff, surrounding code, commit message
- Output: label(TP/FP), confidence(0-1)

## Baselines
- B1 accept all alerts
- B2 Semgrep with simple rule: ignore test files
- B3 XGBoost on hand-made features
- Proposed: Semgrep and CodeBERT with context
- Comparison with and without context

## Metrics
Recall, Precision, F1, FPR, MCC, PR-AUC, latency

## Measurement conditions
Same test set and Semgrep rules, fixed seeds, 3-5 runs: mean +- SD, same hardware for latency.

## Success criteria
- >= 30% fewer false alarms than raw Semgrep at similar recall
- Median analysis time <= 10s
## Running the pilot pipeline

```bash
pip install -r src/ml/requirements.txt
# 1a. Pilot data (fast, ~10 min): CVEfixes-style sample from OSV + GitHub
#     export GITHUB_TOKEN=...; python -m src.ml.data.collect_osv_sample --max-commits 300 --out data/interim/files.parquet
# 1b. Full data: download CVEfixes.db from Zenodo into data/raw/ (not committed, see .gitignore)
python -m src.ml.data.prepare_cvefixes --db data/raw/CVEfixes.db --languages Python --out data/interim/files.parquet
# 2. Rules: pin the community rule set
git clone https://github.com/semgrep/semgrep-rules && git -C semgrep-rules rev-parse HEAD
# 3. Label: Semgrep on pre-fix code, TP if the alert overlaps a line changed by the fix
python -m src.ml.data.label_alerts --files data/interim/files.parquet --rules semgrep-rules/python --out data/processed/alerts.parquet
# 4. Pilot: project split + B1, B2, B3 (5 seeds)
python src/ml/run_pilot.py --alerts data/processed/alerts.parquet --out src/ml/results
# Tests
python -m pytest tests   # or: python tests/run_tests.py
```

Outputs: `results/dataset_summary.json`, `results/metrics.json`,
`results/b3_missed_true_positives.csv`, `results/b3_feature_importance.csv`, `results/test_predictions.csv`.

Figures for the report: `python src/ml/plots.py --results src/ml/results`
