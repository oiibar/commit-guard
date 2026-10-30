import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.ml.data.collect_osv_sample import fix_commits_from_osv, rows_for_commit
from src.ml.data.prepare_cvefixes import clean

OSV = [
    {"id": "GHSA-aaaa", "aliases": ["CVE-2023-1111"],
     "references": [{"type": "FIX", "url": "https://github.com/acme/web/commit/abcdef1234567890"},
                    {"type": "ADVISORY", "url": "https://nvd.nist.gov/x"}]},
    {"id": "PYSEC-1", "aliases": ["CVE-2023-1111"],   # same fix listed twice -> kept once
     "affected": [{"ranges": [{"type": "GIT", "repo": "https://github.com/acme/web.git",
                               "events": [{"introduced": "0"}, {"fixed": "abcdef1234567890"}]}]}]},
    {"id": "GHSA-bbbb", "aliases": [],                 # no CVE -> skipped
     "references": [{"type": "FIX", "url": "https://github.com/x/y/commit/1111111"}]},
]

COMMIT = {"sha": "abcdef1234567890", "parents": [{"sha": "0000parent"}],
          "commit": {"message": "Fix path traversal", "committer": {"date": "2023-01-01T00:00:00Z"}},
          "files": [
              {"filename": "web/files.py", "status": "modified", "additions": 2, "deletions": 0,
               "patch": "@@ -20,3 +20,5 @@\n base = 1\n+if '..' in p:\n+    abort()\n return x"},
              {"filename": "README.md", "status": "modified", "patch": "@@ -1 +1 @@\n-a\n+b"},
              {"filename": "web/new.py", "status": "added", "patch": "@@ -0,0 +1 @@\n+x"},
          ]}


def test_osv_parsing_keeps_cve_fix_commits_once():
    got = list(fix_commits_from_osv(OSV))
    assert got == [("CVE-2023-1111", "acme", "web", "abcdef1234567890")]


def test_commit_to_rows_only_modified_python_and_before_from_parent():
    urls = []
    def fake_get(url):
        urls.append(url); return "code\n" * 30
    rows = rows_for_commit(COMMIT, "CVE-2023-1111", "acme", "web", fake_get)
    assert len(rows) == 1 and rows[0]["filename"] == "web/files.py"
    assert urls == ["https://raw.githubusercontent.com/acme/web/0000parent/web/files.py"]
    df, log = clean(pd.DataFrame(rows))
    assert len(df) == 1 and log["cves"] == 1
