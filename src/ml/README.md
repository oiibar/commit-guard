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

## Design: model input, output and split

This section fixes what the model reads, what it returns and how the data is split. Every number below comes from
`docs/06_ml/03_split_inputs/split_report.md` and `inputs_report.md`. The reports are generated by `data/split.py`,
`features/context.py` and `features/inputs.py`, and the tables here are copies of theirs.

### Input

Each alert becomes a text pair (`text_a`, `text_b`) for CodeBERT, at most 512 tokens. There are four variants. They
share `text_a`, and each one adds parts to `text_b`, so two neighbouring variants differ only in what was added.

| Variant | What the model reads | Role |
|---|---|---|
| V0 | `text_a` only: rule id, language, Semgrep message, the alert lines ±3 from the pre-fix file | "without context" ablation |
| V1 | V0 + the enclosing function from the pre-fix file | the strictly fix-free model, reported next to the headline |
| V2 | V1 + the full diff of the file + the commit message | upper bound only, leaks by design |
| V3 | V1 + the masked diff + the masked commit message | headline |

Token budgets are set in `inputs.budgets` in `configs/main.yaml`. `text_a` is never clipped; 48 tokens are reserved for the
rule, language and message and 64 for the snippet, but the real length is used. After the special tokens, the
`[FUNC]`/`[DIFF]`/`[MSG]` tags and a 4-token margin, the rest goes to the message (up to 50 tokens), then the diff
(up to 130), then the function (up to 190). `[FUNC]` replaces the snippet lines it would repeat with one `[ALERT]`
marker line and is clipped around that marker, not from its top. V1, V2 and V3 use the same per-row budgets. If
`text_a` does not fit, the ±3 context lines are dropped and only the alert lines are kept. Alerts whose lines alone
still do not fit are left out (see the acceptance criteria below).

The enclosing function is found with tree-sitter (grammars pinned in `requirements.txt`). If no function contains the
alert, a ±15-line window is used. Functions longer than 60 lines are cut to ±25 lines around the alert.

| language | alerts | function found | top-level code | template file | parse error | function found, source files |
|---|---|---|---|---|---|---|
| Java | 687 | 69.0% | 0.4% | 30.6% | 0.0% | 99.4% |
| JavaScript | 10,837 | 99.1% | 0.3% | 0.5% | 0.1% | 99.6% |
| PHP | 9,614 | 50.2% | 48.2% | 0.1% | 1.5% | 50.2% |
| Python | 2,871 | 90.7% | 9.2% | 0.0% | 0.1% | 90.7% |
| TypeScript | 1,288 | 98.1% | 0.5% | 1.3% | 0.0% | 99.4% |
| all | 25,297 | 78.7% | 19.5% | 1.1% | 0.7% | 79.6% |

Template files (JSP, Vue, HTML, EJS) have no functions, so the last column leaves them out. On source files the
roadmap target of 90% is met for Java, JavaScript, TypeScript and Python. PHP stays at about half because that many
PHP alerts sit in procedural top-level scripts with no function at all; for them the ±15-line window is the right
context, and the file parsed without error.

| variant | median tokens before | above 512 before | median tokens after | above 512 after |
|---|---|---|---|---|
| V0 | 199 | 1.7% | 198 | 0.0% |
| V1 | 572 | 56.5% | 307 | 0.0% |
| V2 (upper bound, leaks by design) | 1,216 | 93.3% | 460 | 0.0% |
| V3 (headline) | 878 | 77.1% | 385 | 0.0% |

### Output

For each alert the model returns a label (`TP` or `FP`) and a confidence from 0 to 1, the probability that the alert is
real. TP is the positive class. The label is `TP` when the confidence is at least the threshold. The threshold is
chosen on the validation set as described under Metrics, and the response format is the one in "ML interface".

### Leakage

Decision (decision gate 1, 2026-11-28): "V3 headline, V1 beside". V3 (masked diff plus message, with the probe and the
controls) is the headline, and V1 is reported next to it as the strictly fix-free model. Reason: the README names the
diff and the commit message as inputs, and in CVEfixes both come from the fix commit. A model that sees the full diff
can learn "the alert is on a deleted line", which is the label itself (roadmap D.1). V3 keeps the commit context but
removes the part that points at the alert. V1 shows what the model can do with no fix-commit information at all.

The input never uses `label`, `label_spec`, `cwe_match`, `cwe_cve`, `cve_ids`, `cwe_ids`, `diff_parsed`, the post-fix
code, or any count or flag built from fix hunks near the alert. V0 and V1 read only the pre-fix file and the alert.

How V3 masks the diff:

- It drops every hunk whose old-file range overlaps the alert lines or the function text shown in `[FUNC]`, widened by
  10 lines, and it always drops the hunk nearest to the alert. Without the last rule, an empty diff would mean "the fix
  was here".
- It removes all `@@` headers and `\ No newline` markers. The headers hold line numbers and the name of the changed
  function, so the model could work out how far the alert is from the fix. The alert's own line number is never in
  the text.
- It replaces CVE and CWE ids in the diff and the message with `CVE-ID` and `CWE-ID`.

Leakage probe: a logistic regression trained on train with only shape features of the input, scored on val.

| input | val TP share | PR-AUC | ratio | single features (PR-AUC) |
|---|---|---|---|---|
| V3 masked | 7.5% | 0.068 | 0.91 | diff_chars 0.081, hunks_left 0.076, diff_empty 0.076, msg_chars 0.092, func_overlap 0.081 |
| V2 full (reference) | 7.5% | 0.108 | 1.43 | diff_chars 0.118, hunks 0.092, msg_chars 0.093 |

Result: no clear leak in V3. The best probe reaches PR-AUC 0.092 against a val
TP share of 0.075 (ratio 1.23, leak threshold 1.5); all features
together reach 0.068, and the strongest single feature is `msg_chars` (0.092).

V2 is kept only as an upper bound: it shows how far the shortcut through the fix diff can push the scores. It is
labelled that way in every table and is never the headline result.

Limitation (roadmap D.2): the model is trained on fix commits and reads the pre-fix file, but the product sees
ordinary commits. The backend request sends the post-change file text (`files` in "ML interface"), so at serving time
`[ALERT]` and `[FUNC]` come from the file after the commit, and the diff is an ordinary change, not a fix.
`build_inputs(request)` in `features/inputs.py` builds the same strings as training for the same text
(`tests/test_serving_parity.py`), but the text itself comes from a different source. The thesis reports the benchmark
as a proxy for "is this alert related to the security-relevant change".

### Split

The split is made on groups, never on alerts or commits. A group is a connected component of alerts that share a
repository URL, a fork URL from `repo_urls_all`, a CVE id, a commit hash or a pre-fix `code_hash`. URLs are compared
without scheme, `www.`, trailing `/` and `.git`. Splitting on `repo_url` alone is not enough, because some CVE ids
appear in more than one repository and forks carry the same code under another URL.

Groups are taken in a seeded random order and each one goes to the split that is furthest below its 70 / 15 / 15
target by TP+FP alert count. A seed is accepted when every split is within 2 points of its target size and of the
overall TP share, and every language appears in every split. Seeds are tried in order from 20 and judged by these
counts only. Seed 22 was the first to pass and was approved at decision gate 2. AMBIGUOUS alerts get the split of
their group but are left out of the input files and of every TP share.

| split | groups | projects | commits | alerts | TP | FP | AMBIGUOUS | TP share |
|---|---|---|---|---|---|---|---|---|
| train | 1,001 | 1,018 | 1,598 | 17,785 | 1,277 | 15,893 | 615 | 7.4% |
| val | 131 | 135 | 251 | 3,741 | 271 | 3,330 | 140 | 7.5% |
| test | 96 | 99 | 229 | 3,771 | 212 | 3,457 | 102 | 5.8% |
| all | 1,228 | 1,252 | 2,078 | 25,297 | 1,760 | 22,680 | 857 | 7.2% |

Time view (`split_time`): the newest 15% of commits by `author_date` form a second test set, used as a robustness check.
Older alerts whose group also has a commit in the time test set are dropped from that view. Dropped from time train: 4,037 alerts (16.0% of all), 247 commits, 65 groups, 165 TP. Listed in `data/processed/split_time_dropped.csv`.

Hyperparameters and the threshold are tuned on val only. The test set is used once, for the final numbers. Anything
learned from data (rule frequency, vocabulary, scaling) is fitted on train only.

### Acceptance criteria

- ✅ The same project or CVE never appears in two splits. `tests/test_split.py` checks groups, repositories, fork URLs,
  CVE ids, commit hashes and `code_hash` in both the project split and the time view, and checks that moving one
  repository makes it fail.
- ✅ No fix-commit information in the headline input, with the exception agreed at gate 1: V3 uses the masked fix
  diff and message. V1 meets the criterion literally and is reported next to it. The probe finds no clear leak (best probe PR-AUC 0.092 against a val TP share of 0.075).
- ✅ Split sizes are reported in `docs/06_ml/03_split_inputs/split_report.md` and in the table above.
- ✅ No alert is cut by the token limit: 0.0% of the 24,067 input rows have a cut alert. 373 alerts (30 TP; train 350, test 12, val 11)
  whose alert lines alone cannot fit in 512 tokens are left out of the input files and listed in
  `data/processed/inputs_excluded.csv`, so every system is evaluated on the same 24,067 rows.

## Systems compared

| ID | System | Description |
|---|---|---|
| B1 | Raw Semgrep | Accepts all alerts |
| B2 | Semgrep + rule | Simple rule, for example ignore alerts in test files |
| B3 | XGBoost | Hand-made features (rule, file type, location, diff size) |
| Proposed | Semgrep + CodeBERT | Fine-tuned CodeBERT with commit context |
| Ablation | CodeBERT without context | Same model with the alert code only, to show whether context helps |

### Baseline results

Test set, from the generated [baseline report](../../docs/06_ml/04_baselines/baseline_report.md) (mean ± SD over the five seeds):

| system | TP | FP | TN | FN | Recall | Precision | F1 | FPR | MCC | PR-AUC |
|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 210 | 3,447 | 0 | 0 | 1.000 ± 0.000 | 0.057 ± 0.000 | 0.109 ± 0.000 | 1.000 ± 0.000 | 0.000 ± 0.000 | 0.057 ± 0.000 |
| B2 | 210 | 3,426 | 21 | 0 | 1.000 ± 0.000 | 0.058 ± 0.000 | 0.109 ± 0.000 | 0.994 ± 0.000 | 0.019 ± 0.000 | 0.058 ± 0.000 |

- PR-AUC for B1 and B2 uses the 0/1 keep decision as the score, so B1's PR-AUC equals the test TP share.
- B2 hides 21 test alerts, none of them TP, so it costs no recall; it lowers FPR by only 0.6% and fails the success rule.

Acceptance criteria:
- ✅ Recall, Precision, F1, FPR, MCC and PR-AUC reported for both systems: `eval/metrics.py`, `tests/test_metrics.py`, baseline report
- ✅ Fixed seeds: five seeded runs asserted identical in `baselines/rules.py`, `tests/test_baselines.py::test_score_is_identical_over_seeds`
- ✅ Same Semgrep rules: both read one `alerts_labeled.parquet` (Semgrep 1.183.0, rules `a5ad171`), hash checked against `labels_v1_manifest.json`
- ✅ Same test set: `tests/test_baselines.py::test_same_rows_as_inputs_v0`, test `alert_id` hash in `results/baselines_b1_b2.json`

### B3 results

Test set, from the generated [B3 report](../../docs/06_ml/04_baselines/b3_report.md) (mean ± SD over the five seeds; B3-A reads the fix's changed lines and is an upper bound only; B3-M-nosize is B3-M without file length):

| system | TP | FP | TN | FN | Recall | Precision | F1 | FPR | MCC | PR-AUC | threshold |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B3-M | 206.8 | 1,936.0 | 1,511.0 | 3.2 | 0.985 ± 0.009 | 0.106 ± 0.032 | 0.189 ± 0.053 | 0.562 ± 0.216 | 0.208 ± 0.085 | 0.437 ± 0.028 | 0.202 ± 0.077 |
| B3-M-nosize | 197.0 | 1,490.0 | 1,957.0 | 13.0 | 0.938 ± 0.019 | 0.117 ± 0.009 | 0.208 ± 0.014 | 0.432 ± 0.038 | 0.237 ± 0.018 | 0.331 ± 0.057 | 0.131 ± 0.149 |
| B3-A | 210.0 | 0.0 | 3,447.0 | 0.0 | 1.000 ± 0.000 | 1.000 ± 0.000 | 1.000 ± 0.000 | 0.000 ± 0.000 | 1.000 ± 0.000 | 1.000 ± 0.000 | 0.531 ± 0.000 |

- B3-A matches B4 exactly because "overlaps a deleted line" is the label rule (D.1).
- B3-M passes the success rule on the seed mean but only on 3 of 5 seeds alone, and much of its signal is file length and fix size, which are properties of fix commits (report section 5).

Acceptance criteria:
- ✅ 3-5 seeded runs as mean ± SD: five seeds in `results/b3.json`, `tests/test_xgb.py::test_same_seed_gives_identical_scores_and_seeds_differ`
- ✅ Same test set as B1/B2: test `alert_id` hash asserted equal to `baselines_b1_b2.json` in `models/xgb.py`
- ✅ Hyperparameters tuned on validation only: `tune()` refuses test rows (`tests/test_xgb.py::test_tune_refuses_test_rows`), parameters frozen in `configs/main.yaml` before `--stage final`

### CodeBERT results

Test set, from the generated [main results](../../docs/06_ml/06_evaluation/main_results.md) (mean ± SD over seeds; CB-V2 reads the full diff and is an upper bound only):

| system | Recall | Precision | FPR | PR-AUC | seeds passing |
|---|---|---|---|---|---|
| B3-M | 0.985 ± 0.009 | 0.106 ± 0.032 | 0.562 ± 0.216 | 0.437 ± 0.028 | 3 of 5 |
| CB-V0 | 0.975 ± 0.014 | 0.061 ± 0.003 | 0.920 ± 0.052 | 0.125 ± 0.019 | 0 of 3 |
| CB-V1 | 0.983 ± 0.003 | 0.061 ± 0.001 | 0.929 ± 0.016 | 0.131 ± 0.032 | 0 of 3 |
| CB-V2 (upper bound) | 0.898 ± 0.030 | 0.080 ± 0.017 | 0.646 ± 0.146 | 0.253 ± 0.032 | 0 of 3 |
| CB-V3 | 0.962 ± 0.008 | 0.061 ± 0.004 | 0.899 ± 0.058 | 0.124 ± 0.046 | 0 of 3 |
| CB-control | 0.943 ± 0.074 | 0.061 ± 0.002 | 0.885 ± 0.090 | 0.120 ± 0.012 | 0 of 3 |

- CB-V3, the planned model, fails the success rule on the mean and on every seed. B3-M passes on the mean, fails on the worst seed and passes alone on 3 of 5 seeds. CodeBERT is a negative result. B6-size (file length alone, one deterministic run) also passes the rule (FPR 0.398, recall 0.971, PR-AUC 0.384 vs 0.437 for B3-M), and on the time split B3-M fails the recall limit on all 5 seeds (`docs/06_ml/07_paper_checks/report.md`). B3-M latency: median 58 ms per commit (`eval/latency_b3.py`).
- Context adds nothing measurable: V0, V1 and V3 differ by less than the seed SD, and the control (another commit's diff and message) scores about the same as V3.
- The V3 seed-54 model, saved as the final model because it had the highest val PR-AUC, gives almost constant scores (10 distinct values at 4 decimals on val). It was kept because the selection rule was fixed before test was opened.
- Reports: [CodeBERT report](../../docs/06_ml/05_codebert/codebert_report.md), [main results](../../docs/06_ml/06_evaluation/main_results.md), [latency](../../docs/06_ml/06_evaluation/latency.md), [error analysis](../../docs/06_ml/06_evaluation/error_analysis.md). Generated by `eval/phase8_report.py`.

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

### Success criteria (targets and results)

Measured values and the verdict are in [main_results.md](../../docs/06_ml/06_evaluation/main_results.md).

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
| `alerts[].cwe` | string or list | Optional. Semgrep rule metadata `cwe`, used by the XGBoost model |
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
| `model_version` | string | Which model answered, `b3-m-xgb-seed54` (XGBoost, `src/ml/predict.py`), or `dummy-0.1` when that file is missing |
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