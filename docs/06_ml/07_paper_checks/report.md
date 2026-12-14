# Paper checks: one-feature baselines, time split, leave-file-out, B3-M latency

Added on 2026-12-09 for the IEEE DG 2027 paper. Raw numbers: `src/ml/results/main_table.csv`, `bootstrap.csv`,
`time_split.csv`, `time_split_seeds.csv`, `leave_file_out.csv`, `latency_summary.json` (`b3_m`), `latency_b3.csv`,
`results/paper_tables/*.csv`. The paper does not use the earlier 100-label audit in `02_labeling/labeling_report.md`
(team decision); label validity is stated as a threat to validity. TP share here is TP / (TP + FP); the labeling report
divides by all alerts including ambiguous ones (7.0% vs 7.2% overall).

## 1. One-feature baselines (grouped test set)

Same protocol as B3: threshold picked on val for recall 0.97, applied unchanged to test, 1000 repository bootstrap draws.

| system | what it uses | recall | FPR | precision | PR-AUC (95% CI) | passes rule |
|---|---|---|---|---|---|---|
| B5-rule | train precision of the Semgrep rule (`rule_rate`, k = 20) | 0.990 | 0.911 | 0.062 | 0.151 (0.081 to 0.282) | no |
| B6-size | file length, smaller file first | 0.971 | 0.398 | 0.129 | 0.384 (0.274 to 0.535) | yes |
| B3-M | 31 features, 5 seeds | 0.985 ± 0.009 | 0.562 ± 0.216 | 0.106 ± 0.032 | 0.437 (0.323 to 0.664) | 3 of 5 seeds |
| B3-M-nosize | B3-M without `code_lines`, `rel_pos` | 0.938 ± 0.019 | 0.432 ± 0.038 | 0.117 ± 0.009 | 0.331 (0.249 to 0.475) | 1 of 5 seeds |

- Rule precision alone is weak: B3-M does not just learn which Semgrep rules tend to be right.
- **File length alone meets the success rule** and has a lower FPR than B3-M at its val threshold. B3-M ranks better
  (PR-AUC 0.437 vs 0.384) but the intervals overlap. Most of B3-M's useful signal is file length, a property of
  vulnerability-fix commits (small files are more often the fixed file), not of the flagged code.

## 2. Time split

Train on older commits, test on the newest 15% (`split_time`). Val for thresholds and early stopping = newest 15% of the
time-train commits, same rule; groups that cross a boundary are dropped. B3 parameters are the grouped-split ones, not
re-tuned (tuned on grouped val, which overlaps time train/test in calendar time: a mild selection bias).

| set | alerts | commits | TP share | dates |
|---|---|---|---|---|
| time train | 12,725 | 1,143 | 0.089 | 2005-10-03 to 2022-10-03 |
| time val | 2,062 | 222 | 0.067 | 2022-10-03 to 2023-08-12 |
| time test | 3,196 | 302 | 0.074 | 2023-08-14 to 2024-07-22 |

| system | recall | FPR | PR-AUC | seeds passing |
|---|---|---|---|---|
| B1 | 1.000 | 1.000 | 0.074 | 0 of 1 |
| B5-rule | 0.949 | 0.782 | 0.105 | 0 of 1 |
| B6-size | 0.949 | 0.539 | 0.325 | 0 of 1 (recall drop 5.1 pp) |
| B3-M | 0.929 ± 0.008 | 0.369 ± 0.049 | 0.402 ± 0.021 | 0 of 5 (recall drop > 5 pp) |
| B3-M-nosize | 0.967 ± 0.012 | 0.573 ± 0.071 | 0.252 ± 0.013 | 5 of 5 |

- The ranking holds over time: B3-M PR-AUC 0.402 vs 0.437 on the grouped test, and the order B3-M > B6-size > B3-M-nosize > B5-rule stays.
- The val threshold does not transfer: B3-M keeps recall 0.971 on time val but drops to 0.929 on time test, so it fails the
  recall limit on every seed while cutting FPR to 0.369. B3-M-nosize passes on all seeds. Threshold calibration under drift
  is a limitation to state in the paper.

## 3. Leave-file-out (grouped test)

The largest file holds 12.3% of test alerts, the top 3 hold 31.3%. All three contain only false positives.

| system | files left out | alerts | recall | FPR | PR-AUC | passes |
|---|---|---|---|---|---|---|
| B3-M | 0 / 1 / 3 | 3,657 / 3,207 / 2,514 | 0.985 / 0.985 / 0.985 | 0.562 / 0.584 / 0.684 | 0.437 / 0.437 / 0.438 | 3 / 3 / 3 of 5 |
| B3-M-nosize | 0 / 1 / 3 | same | 0.938 / 0.938 / 0.938 | 0.432 / 0.494 / 0.638 | 0.331 / 0.331 / 0.332 | 1 / 1 / 0 of 5 |
| B6-size | 0 / 1 / 3 | same | 0.971 / 0.971 / 0.971 | 0.398 / 0.458 / 0.596 | 0.384 / 0.384 / 0.384 | yes / yes / yes |

PR-AUC does not depend on these files. FPR does: part of the FPR gain comes from filtering a few large files with many
false alarms. B3-M still passes the rule on 3 of 5 seeds without the top 3 files.

## 4. B3-M latency

`eval/latency_b3.py`: B3-M refit with seed 54 reproduces the saved test scores exactly (max difference 0), the saved
model (`results/models/B3-M_seed54.json`) is reloaded, and a serving path builds features from each commit's raw alerts
and file contents (context extraction with tree-sitter, 31 features, `predict_proba`). Its scores equal the saved test
scores on all 3,657 test alerts (max difference 0). Same 223 test commits as the CodeBERT run, but B3-M scores every
Semgrep alert in them (3,764, as the backend would), while the CodeBERT run scored the 3,657 labelled ones; this favours
CodeBERT. GitHub fetch and Semgrep are not included in either, so the latency "pass" in `success_verdict.json` is ML time
against the end-to-end limits, not an end-to-end measurement.

| model | median per commit | p95 per commit | per alert (median) | model load |
|---|---|---|---|---|
| B3-M (XGBoost, CPU) | 58 ms | 184 ms | 15.5 ms | 0.04 s |
| CB-V3 (CodeBERT, CPU, 4 threads) | 1.23 s | 24.1 s | n/a | see `latency.md` |

Feature building (mostly tree-sitter parsing) is 87% of B3-M time. Hardware: AMD Ryzen 5 5600H, Windows 11, 3 passes.

## 5. Reproduce

```
python baselines/single_feature.py   # B5-rule, B6-size score files
python eval/latency_b3.py            # B3-M latency (run on an idle machine)
python eval/main_table.py            # main table, bootstrap, verdict (includes B5, B6 and B3-M latency)
python eval/paper_checks.py          # time split, leave-file-out, paper tables, PR figure
python eval/phase8_report.py         # regenerates docs/06_ml/06_evaluation/*.md
```
