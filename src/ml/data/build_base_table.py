from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

import duckdb
import pandas as pd

ML_ROOT = Path(__file__).resolve().parents[1]
if str(ML_ROOT) not in sys.path:
    sys.path.insert(0, str(ML_ROOT))

import utils

STAGE = "[preprocess/base_table]"

REQUIRED = {
    "file_change": ["file_change_id", "hash", "filename", "old_path", "new_path", "change_type",
                    "diff", "diff_parsed", "code_before", "programming_language"],
    "commits": ["hash", "repo_url", "msg", "author_date"],
    "fixes": ["cve_id", "hash", "repo_url"],
    "cwe_classification": ["cve_id", "cwe_id"],
}


def log(msg: str) -> None:
    print(f"{STAGE} {msg}", flush=True)


def write_schema_report(db_path: Path, out: Path) -> dict[str, Any]:
    con = sqlite3.connect(db_path)
    tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
    info: dict[str, list[str]] = {}
    counts: dict[str, int] = {}
    lines = [f"CVEfixes schema report  ({db_path})", "=" * 72, ""]
    for t in tables:
        cols = con.execute(f'PRAGMA table_info("{t}")').fetchall()
        info[t] = [c[1] for c in cols]
        counts[t] = con.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
        lines.append(f"TABLE {t}  rows={counts[t]}")
        for c in cols:
            lines.append(f"    {c[1]:<28} {c[2] or 'ANY'}")
        lines.append("")

    row = con.execute(
        "SELECT c.hash, c.repo_url, c.msg, f.filename, f.diff, f.code_before "
        "FROM commits c JOIN file_change f ON f.hash = c.hash "
        "WHERE f.change_type LIKE '%MODIFY' AND length(f.code_before) > 200 AND length(f.diff) > 100 "
        "ORDER BY c.hash LIMIT 1").fetchone()
    con.close()
    if row:
        h, repo, msg, fn, diff, code = row
        lines += ["SAMPLE COMMIT", "-" * 72, f"hash: {h}", f"repo: {repo}", f"file: {fn}", "",
                  "--- commit message ---", *str(msg).splitlines()[:15], "",
                  "--- diff (first 40 lines) ---", *str(diff).splitlines()[:40], "",
                  "--- code_before (first 40 lines) ---", *str(code).splitlines()[:40], ""]
    out.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    log(f"schema report -> {out}")
    return {"tables": info, "counts": counts}


def check_required_columns(schema: dict[str, list[str]]) -> None:
    problems = []
    for t, cols in REQUIRED.items():
        if t not in schema:
            problems.append(f"table {t} missing")
            continue
        for c in cols:
            if c not in schema[t]:
                problems.append(f"{t}.{c} missing")
    if problems:
        raise SystemExit(f"{STAGE} schema differs from expectation: {problems}")
    log("required tables/columns present: OK")


BASE_SQL = r"""
WITH fc AS (
    SELECT
        TRY_CAST(file_change_id AS BIGINT) AS file_change_id,
        hash, filename, old_path, new_path, change_type,
        programming_language, diff, diff_parsed, code_before,
        (code_before IS NULL OR code_before = '' OR code_before = 'None')   AS has_empty_code_before,
        (diff IS NULL OR diff = '' OR diff = 'None')                        AS has_empty_diff
    FROM s.file_change
),
cm AS (
    SELECT
        hash,
        min(repo_url)                                   AS repo_url,
        string_agg(DISTINCT repo_url, ';' ORDER BY repo_url) AS repo_urls_all,
        count(DISTINCT repo_url)                        AS n_repos_for_hash,
        min(msg)                                        AS msg,
        min(author_date)                                AS author_date
    FROM s.commits
    GROUP BY hash
),
cves AS (
    SELECT hash,
           string_agg(DISTINCT cve_id, ';' ORDER BY cve_id) AS cve_ids,
           count(DISTINCT cve_id)                            AS n_cves
    FROM s.fixes GROUP BY hash
),
cwes AS (
    SELECT fx.hash,
           string_agg(DISTINCT cc.cwe_id, ';' ORDER BY cc.cwe_id) AS cwe_ids,
           count(DISTINCT cc.cwe_id)                               AS n_cwes
    FROM s.fixes fx JOIN s.cwe_classification cc ON cc.cve_id = fx.cve_id
    GROUP BY fx.hash
),
per_commit AS (
    SELECT hash, count(*) AS files_in_commit FROM s.file_change GROUP BY hash
)
SELECT
    fc.file_change_id, fc.hash, cm.repo_url, cm.repo_urls_all, cm.n_repos_for_hash,
    fc.filename, fc.old_path, fc.new_path, fc.change_type, fc.programming_language,
    fc.diff, fc.diff_parsed, fc.code_before, cm.msg, cm.author_date,
    cves.cve_ids, cwes.cwe_ids,
    CASE WHEN fc.has_empty_diff THEN 0 ELSE len(regexp_extract_all(fc.diff, '(?m)^\+')) END AS diff_added,
    CASE WHEN fc.has_empty_diff THEN 0 ELSE len(regexp_extract_all(fc.diff, '(?m)^-'))  END AS diff_deleted,
    CASE WHEN fc.has_empty_code_before THEN 0
         ELSE len(regexp_extract_all(fc.code_before, '\n')) + 1 END                      AS code_lines,
    CASE WHEN fc.has_empty_code_before THEN 0 ELSE strlen(fc.code_before) END            AS code_bytes,
    coalesce(length(cm.msg), 0)                                                           AS msg_len,
    per_commit.files_in_commit,
    coalesce(cves.n_cves, 0)                                                              AS n_cves,
    coalesce(cwes.n_cwes, 0)                                                              AS n_cwes,
    fc.has_empty_code_before,
    fc.has_empty_diff,
    (cm.msg IS NULL OR cm.msg = '' OR cm.msg = 'None')                                    AS has_empty_msg,
    TRY_CAST(substr(cm.author_date, 1, 4) AS INTEGER)                                     AS commit_year,
    diff_added + diff_deleted                                                             AS diff_lines
FROM fc
LEFT JOIN cm         ON cm.hash = fc.hash
LEFT JOIN cves       ON cves.hash = fc.hash
LEFT JOIN cwes       ON cwes.hash = fc.hash
LEFT JOIN per_commit ON per_commit.hash = fc.hash
"""


def build(db_path: Path, out_parquet: Path) -> duckdb.DuckDBPyConnection:
    con = duckdb.connect()
    con.execute("INSTALL sqlite; LOAD sqlite;")
    con.execute(f"ATTACH '{db_path.as_posix()}' AS s (TYPE sqlite, READ_ONLY)")
    con.execute(f"CREATE TABLE base AS {BASE_SQL}")
    con.execute(f"COPY base TO '{out_parquet.as_posix()}' (FORMAT PARQUET, COMPRESSION ZSTD)")
    log(f"base table -> {out_parquet} ({out_parquet.stat().st_size/1e6:.0f} MB)")
    return con


def run_checks(con: duckdb.DuckDBPyConnection, counts: dict[str, int]) -> dict[str, Any]:
    checks: dict[str, Any] = {}
    n_base = con.execute("SELECT count(*) FROM base").fetchone()[0]
    checks["rows_base"] = n_base
    checks["rows_file_change"] = counts["file_change"]
    checks["row_count_preserved"] = n_base == counts["file_change"]
    checks["file_change_id_unique"] = con.execute(
        "SELECT count(*) = count(DISTINCT file_change_id) AND count(*) FILTER (WHERE file_change_id IS NULL) = 0 "
        "FROM base").fetchone()[0]
    checks["rows_without_commit"] = con.execute("SELECT count(*) FROM base WHERE repo_url IS NULL").fetchone()[0]
    checks["hashes_with_multiple_repos"] = con.execute(
        "SELECT count(DISTINCT hash) FROM base WHERE n_repos_for_hash > 1").fetchone()[0]
    agree = con.execute("""
        SELECT avg(CASE WHEN b.diff_added = TRY_CAST(f.num_lines_added AS INTEGER) THEN 1 ELSE 0 END)
        FROM base b JOIN s.file_change f ON b.file_change_id = TRY_CAST(f.file_change_id AS BIGINT)
        WHERE TRY_CAST(f.num_lines_added AS INTEGER) IS NOT NULL""").fetchone()[0]
    checks["diff_added_agrees_with_num_lines_added"] = round(float(agree or 0), 4)
    checks["n_commits"] = con.execute("SELECT count(DISTINCT hash) FROM base").fetchone()[0]
    checks["n_projects"] = con.execute("SELECT count(DISTINCT repo_url) FROM base").fetchone()[0]
    ok = (checks["row_count_preserved"] and checks["file_change_id_unique"]
          and checks["rows_without_commit"] == 0 and (agree or 0) >= 0.95)
    checks["CHECK"] = "OK" if ok else "FAILED"
    for k, v in checks.items():
        log(f"  {k}: {v}")
    return checks


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", type=Path, default=None)
    args = ap.parse_args(argv)
    cfg = utils.load_config(args.config)
    db_path = ML_ROOT / cfg["paths"]["db_file"]
    interim = utils.data_dir("interim", cfg)
    if not db_path.exists():
        raise SystemExit(f"{STAGE} {db_path} not found, run download_cvefixes.py first")

    t0 = time.time()
    schema = write_schema_report(db_path, interim / "schema_report.txt")
    check_required_columns(schema["tables"])
    pd.Series(schema["counts"], name="rows").rename_axis("table").to_csv(interim / "table_counts.csv")

    con = build(db_path, interim / "base_table.parquet")
    checks = run_checks(con, schema["counts"])
    checks["seconds"] = round(time.time() - t0)
    (interim / "base_table_checks.json").write_text(json.dumps(checks, indent=2), encoding="utf-8", newline="\n")
    con.close()
    if checks["CHECK"] != "OK":
        raise SystemExit(f"{STAGE} CHECK FAILED, see {interim / 'base_table_checks.json'}")
    log(f"done in {checks['seconds']} s")


if __name__ == "__main__":
    main()
