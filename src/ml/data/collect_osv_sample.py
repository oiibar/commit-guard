"""Collect a small CVEfixes-style PILOT sample directly from GitHub.

Why: the full CVEfixes v1.0.8 dump is 11.8 GB. For the pilot we rebuild a small
sample with the same procedure CVEfixes uses (Bhandari et al., 2021):
    CVE record -> reference to the fixing commit -> GitHub commit
    -> diff + commit message + file content BEFORE the fix (parent commit).

CVE -> commit links come from the OSV database export for PyPI
(https://osv.dev, includes the GitHub Advisory and PyPA advisory databases).

Output has the SAME columns as prepare_cvefixes.py and goes through the same
clean() step, so label_alerts.py and run_pilot.py work unchanged.

Usage:
    export GITHUB_TOKEN=ghp_xxx        # any personal token, no scopes needed
    python -m src.ml.data.collect_osv_sample --max-commits 300 --out data/interim/files.parquet
"""
import argparse
import io
import json
import os
import random
import re
import sys
import time
import zipfile
from pathlib import Path

import pandas as pd
import requests

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from src.ml.data.prepare_cvefixes import clean  # noqa: E402

OSV_PYPI = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
COMMIT_RE = re.compile(r"https?://github\.com/([^/]+)/([^/]+)/commit/([0-9a-f]{7,40})", re.I)


def fix_commits_from_osv(records):
    """Yield (cve_id, owner, repo, sha) for every advisory with a CVE alias and a GitHub fix commit."""
    seen = set()
    for rec in records:
        ids = [rec.get("id", "")] + rec.get("aliases", [])
        cves = sorted(i for i in ids if i.startswith("CVE-"))
        if not cves:
            continue
        urls = [r.get("url", "") for r in rec.get("references", []) if r.get("type") in ("FIX", "WEB")]
        for aff in rec.get("affected", []):
            for rng in aff.get("ranges", []):
                if rng.get("type") == "GIT" and "github.com" in rng.get("repo", ""):
                    for ev in rng.get("events", []):
                        if "fixed" in ev:
                            urls.append(rng["repo"].rstrip("/").removesuffix(".git") + "/commit/" + ev["fixed"])
        for u in urls:
            m = COMMIT_RE.match(u)
            if m:
                owner, repo, sha = m.group(1), m.group(2).removesuffix(".git"), m.group(3).lower()
                key = (owner.lower(), repo.lower(), sha[:12])
                if key not in seen:
                    seen.add(key)
                    yield cves[0], owner, repo, sha


def load_osv(session):
    r = session.get(OSV_PYPI, timeout=120)
    r.raise_for_status()
    with zipfile.ZipFile(io.BytesIO(r.content)) as z:
        for name in z.namelist():
            if name.endswith(".json"):
                yield json.loads(z.read(name))


def rows_for_commit(commit, cve_id, owner, repo, get_text):
    """Turn one GitHub commit JSON into file_change rows (Python, modified files only)."""
    if not commit.get("parents"):
        return []
    parent = commit["parents"][0]["sha"]
    msg = commit["commit"]["message"]
    date = commit["commit"]["committer"]["date"]
    rows = []
    for f in commit.get("files", []):
        name = f["filename"]
        if not name.endswith(".py") or f.get("status") != "modified" or "patch" not in f:
            continue
        old = f.get("previous_filename", name)
        before = get_text(f"https://raw.githubusercontent.com/{owner}/{repo}/{parent}/{old}")
        if not before:
            continue
        rows.append({
            "file_change_id": f"{commit['sha'][:12]}_{len(rows)}",
            "hash": commit["sha"], "repo_url": f"https://github.com/{owner}/{repo}",
            "cve_id": cve_id, "filename": name, "old_path": old,
            "change_type": "ModificationType.MODIFY",
            "diff": f["patch"], "code_before": before,
            "num_lines_added": f.get("additions", 0), "num_lines_deleted": f.get("deletions", 0),
            "programming_language": "Python", "msg": msg, "committer_date": date,
        })
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-commits", type=int, default=300)
    ap.add_argument("--seed", type=int, default=20)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    s = requests.Session()
    token = os.environ.get("GITHUB_TOKEN")
    api_headers = {"Accept": "application/vnd.github+json"}
    if token:
        api_headers["Authorization"] = f"Bearer {token}"
    else:
        print("WARNING: no GITHUB_TOKEN, GitHub allows only 60 API calls per hour", file=sys.stderr)

    def get_text(url):
        r = s.get(url, timeout=30)
        return r.text if r.status_code == 200 else None

    print("downloading OSV PyPI advisories ...", file=sys.stderr)
    candidates = list(fix_commits_from_osv(load_osv(s)))
    random.Random(args.seed).shuffle(candidates)
    print(f"{len(candidates)} CVE fix commits on GitHub found in OSV", file=sys.stderr)

    rows, tried, failed = [], 0, 0
    for cve_id, owner, repo, sha in candidates:
        if tried >= args.max_commits:
            break
        tried += 1
        r = s.get(f"https://api.github.com/repos/{owner}/{repo}/commits/{sha}", headers=api_headers, timeout=30)
        if r.status_code == 403 and r.headers.get("X-RateLimit-Remaining") == "0":
            print("rate limit reached, stopping early", file=sys.stderr)
            break
        if r.status_code != 200:
            failed += 1
            continue
        rows += rows_for_commit(r.json(), cve_id, owner, repo, get_text)
        if tried % 25 == 0:
            print(f"{tried}/{args.max_commits} commits, {len(rows)} python files", file=sys.stderr)
        time.sleep(0.05)

    df, log = clean(pd.DataFrame(rows))
    log = {"source": "OSV PyPI export -> GitHub (CVEfixes procedure)", "osv_candidates": len(candidates),
           "commits_tried": tried, "commits_failed": failed, **log}
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(args.out, index=False)
    Path(args.out).with_suffix(".log.json").write_text(json.dumps(log, indent=2))
    print(json.dumps(log, indent=2))


if __name__ == "__main__":
    main()
