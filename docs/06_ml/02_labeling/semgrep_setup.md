# Semgrep scan setup

Semgrep 1.183.0 (Docker), rules `semgrep-rules` @ a5ad1714 filtered to `category: security` (641 rules, `labeling/semgrep_scan.py rules`).

## Why a long-lived container with the tree on the container FS
- Native Windows Semgrep silently skips files over MAX_PATH (55 of 11,284 paths exceed 260 chars). Linux in Docker has no such limit.
- A bind mount of `data/` is walked at ~5 min per run (`find` over 11,285 files = 4m42s). A 50-folder smoke ran 22+ min and never finished.
- Fix: `scan` auto-runs `stage`: container `cg-semgrep` (sleep infinity), `docker cp` of `interim/scan` -> `/scan` (91 s) and rules -> `/rules`. Only `semgrep_raw` is bind-mounted (`/out`) for outputs. Each shard is a `docker exec`.
- The container is left running between runs; `stage` recreates it. Remove with `docker rm -f cg-semgrep`.
- Before a full run delete `semgrep_raw/smoke.*` and `retry.*` (collect reuses an existing retry.json).

## Flags that matter
- `--no-git-ignore --project-root .` plus an empty `/scan/.semgrepignore`: otherwise default ignores (e.g. `tests/`) drop files.
- `--verbose` makes the JSON include `paths.skipped` (absent otherwise); used for not_targeted reasons.
- check_id looks like `rules.<lang>.<...>`; the `rules.` prefix is stripped.

## Parallelism: `--x-parmap --jobs 2`, two shards at a time
- The default threads mode silently drops results. In one run a single file (`card.php`) lost 20 alerts after a rule timeout, and another file lost 7 with no error at all. Parmap mode gave identical results on two runs of the same 97 folders, so every shard was scanned with it and the earlier threads-mode outputs were discarded.
- Each parmap shard uses about one core. Five shards at once ran the container out of memory (exit 137), so the full run used `xargs -P 2` over `scan --shard K --resume`. A shard took 15 to 40 minutes, depending on how many other shards ran at the same time.
- `collect` rescans the files that had hard errors with a 120 s timeout. PartialParsing does not count as a hard error, because Semgrep still reports the alerts on the parts it parsed.
- Self-test (`data/interim/selftest`, vulnerable samples in all 5 languages plus one under `tests/`): two parmap runs gave the same 18 alerts, including the `tests/` file.
- Smoke test: 50 folders, 98 results, 1 error (PHP PartialParsing, unchanged on the 120 s retry).

## Test files and Defender
Windows Defender quarantines files containing classic exploit samples (e.g. PHP `eval($_GET[...])`) and a script writing them, so selftest samples must avoid those patterns.
