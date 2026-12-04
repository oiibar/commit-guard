# Data report

Written by hand from the phase 2 data notebooks. Source: CVEfixes v1.0.8 (Zenodo record 13118970), dataset version v1, build of 2026-11-12.

## Key findings

- The raw data has 51,342 changed files from 11,185 commits in 3,850 projects.
- After scope filters 13,198 files remain. After cleaning 11,284 files remain (22% of the raw rows), from 4,708 commits and 2,297 projects.
- The largest cut is the filter for modified files, which removes 13,703 rows.
- Near-duplicate removal (token-set Jaccard above 0.9) found 955 groups. Random file pairs stay below 0.26 at the 99th percentile.
- Sizes are skewed. The median fix changes 9 lines (mean 68) and the median file has 148 lines (mean 745).

## Method

- Scope filters, in order: modified files with a pre-fix version, languages Semgrep supports, file size up to 1,048,576 bytes, no vendored paths, commits with at most 30 files.
- Languages: PHP, Python, JavaScript, TypeScript, Java. C and C++ are excluded because the Semgrep C rules are weak.
- Cleaning: exact duplicates, fork copies (the repository with most GitHub stars is kept), near-duplicates within a language, broken rows.
- Every removed row is logged with a reason (40,058 rows in total).

## Results

| Stage | Files | Commits | Projects |
|---|---|---|---|
| Raw | 51,342 | 11,185 | 3,850 |
| Modified files only | 37,639 | 11,154 | 3,833 |
| Language supported by Semgrep | 30,914 | 10,466 | 3,600 |
| Chosen languages | 18,007 | 5,296 | 2,353 |
| After all scope filters | 13,198 | 5,160 | 2,302 |
| After exact duplicates | 12,722 | 5,160 | 2,302 |
| After near-duplicates (final) | 11,284 | 4,708 | 2,297 |

| Language | Files | Commits | Projects |
|---|---|---|---|
| PHP | 4,753 | 2,094 | 785 |
| Python | 1,945 | 920 | 506 |
| JavaScript | 1,822 | 1,057 | 742 |
| Java | 1,407 | 503 | 283 |
| TypeScript | 1,357 | 624 | 427 |

![Files remaining after each stage, and rows dropped per reason](figures/11_cleaning_impact.png)

## Limits

- A few projects dominate the raw data: torvalds/linux has 10% of all commits and the top 20 projects have 29%. For this reason the split is by project.
- File size explains about 2% of fix size (R² 0.02).
- The md5 of the Zenodo archive was not verified.
