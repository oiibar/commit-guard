"""Select and clean CVE-fixing file changes from the CVEfixes SQLite database.

CVEfixes (Bhandari et al., 2021) is distributed as CVEfixes.db (SQLite) with the
tables fixes, commits, file_change, cve, cwe ... (download from Zenodo).

Inclusion: CVE-linked fix commit, modified file (not added/deleted), code_before and
diff present, language in --languages, diff not larger than --max-changed lines.
Exclusion: duplicate (repo, hash, file), duplicate code_before (same file reused by
several CVEs), test/vendor/minified files are kept but flagged (B2 uses the flag).

Usage:
    python -m src.ml.data.prepare_cvefixes --db data/raw/CVEfixes.db \
        --languages Python --out data/interim/files.parquet
"""
import argparse
import hashlib
import json
import sqlite3
from pathlib import Path

import pandas as pd

QUERY = """
SELECT fc.file_change_id, fc.hash, f.repo_url, f.cve_id, fc.filename, fc.old_path,
       fc.change_type, fc.diff, fc.code_before, fc.num_lines_added,
       fc.num_lines_deleted, fc.programming_language, c.msg, c.committer_date
FROM file_change fc
JOIN fixes f   ON f.hash = fc.hash
JOIN commits c ON c.hash = fc.hash AND c.repo_url = f.repo_url
WHERE fc.programming_language IN ({langs})
"""

TEST_HINTS = ("test", "tests", "spec", "fixture", "example", "examples", "docs")


def is_test_path(path):
    parts = str(path).lower().replace("\\", "/").split("/")
    name = parts[-1]
    return any(p in TEST_HINTS for p in parts[:-1]) or name.startswith("test_") \
        or name.endswith("_test.py") or name.endswith(".spec.js")


def load_cvefixes(db_path, languages):
    con = sqlite3.connect(db_path)
    q = QUERY.format(langs=",".join("?" * len(languages)))
    df = pd.read_sql_query(q, con, params=list(languages))
    con.close()
    return df


def clean(df, max_changed=500):
    log = {"raw_rows": len(df)}
    df = df[df["change_type"].astype(str).str.contains("MODIFY", na=False)]
    log["after_modify_only"] = len(df)
    df = df[df["code_before"].notna() & (df["code_before"].str.len() > 0)]
    df = df[df["diff"].notna() & df["diff"].str.contains("@@", na=False)]
    log["after_code_and_diff_present"] = len(df)
    changed = df["num_lines_added"].fillna(0) + df["num_lines_deleted"].fillna(0)
    df = df[changed <= max_changed]
    log["after_max_changed"] = len(df)
    # one row per (repo, commit, file): the same commit can fix several CVEs
    df = df.sort_values("cve_id").drop_duplicates(["repo_url", "hash", "filename"])
    log["after_dedup_commit_file"] = len(df)
    # identical pre-fix files (forks, mirrors, re-used commits) would leak across splits
    df["code_sha1"] = df["code_before"].map(lambda s: hashlib.sha1(s.encode("utf-8", "replace")).hexdigest())
    df = df.drop_duplicates("code_sha1")
    log["after_dedup_code"] = len(df)
    df["is_test_path"] = df["filename"].map(is_test_path) | df["old_path"].fillna("").map(is_test_path)
    log["repos"] = int(df["repo_url"].nunique())
    log["commits"] = int(df["hash"].nunique())
    log["cves"] = int(df["cve_id"].nunique())
    return df.reset_index(drop=True), log


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--languages", nargs="+", default=["Python"])
    ap.add_argument("--max-changed", type=int, default=500)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    df, log = clean(load_cvefixes(args.db, args.languages), args.max_changed)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(args.out, index=False)
    Path(args.out).with_suffix(".log.json").write_text(json.dumps(log, indent=2))
    print(json.dumps(log, indent=2))


if __name__ == "__main__":
    main()
