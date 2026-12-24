# PoC for the riskiest NFR: can POST /analyze (GitHub fetch + Semgrep + B3-M model)
# answer within NFR-1 (median <= 10 s, p95 <= 30 s) for real commits with <= 500 changed lines?
#
#   python src/backend/poc/latency_poc.py select   # fixes the commit list before measuring -> commits.csv
#   python src/backend/poc/latency_poc.py run      # runs /analyze on every commit -> results.csv, summary.json
#   add "extra" to either command for the commits that raise alerts -> commits_extra.csv, results_extra.csv, ...
#
# The run saves every analysis like the server does: PostgreSQL if DATABASE_URL is set, else a local SQLite file.
#
# Set GITHUB_TOKEN first (60 requests per hour without it). The token is never printed or saved.
import csv
import json
import platform
import re
import statistics
import sys
import time
from pathlib import Path

import requests

POC = Path(__file__).resolve().parent
sys.path.insert(0, str(POC.parent))

from fetch_diff import API, github_headers  # noqa: E402
from scanner import LANGUAGES  # noqa: E402

# one or two public repositories per supported language, chosen before measuring
REPOS = ["pallets/flask", "psf/requests", "expressjs/express", "sindresorhus/ky",
         "google/gson", "spring-projects/spring-petclinic", "guzzle/guzzle", "laravel/framework"]
# deliberately vulnerable apps, so the model gets alerts to score; reported apart from the 24 frozen commits
REPOS_EXTRA = ["adeyosemanputra/pygoat", "digininja/DVWA", "juice-shop/juice-shop", "WebGoat/WebGoat"]
# extra commits must add a line with a risky call (fixed before measuring, never based on scan results)
RISKY = re.compile(r"\beval\(|\bexec\(|os\.system|shell\s*=\s*True|pickle\.loads?|yaml\.load|md5|"
                   r"mysqli?_query|innerHTML|createStatement|Runtime\.getRuntime|unserialize\(|SELECT .* FROM")
PER_REPO = 3
MAX_CHANGED = 500
LIMIT_MEDIAN, LIMIT_P95 = 10.0, 30.0


def paths(name):
    tail = "" if name == "main" else f"_{name}"
    return POC / f"commits{tail}.csv", POC / f"results{tail}.csv", POC / f"summary{tail}.json"


def select(name):
    rows = []
    for repo in REPOS if name == "main" else REPOS_EXTRA:
        listing = []
        for page in range(1, 2 if name == "main" else 6):  # extra: look up to 150 commits back
            r = requests.get(f"{API}/repos/{repo}/commits", params={"per_page": 30, "page": page},
                             headers=github_headers(), timeout=10)
            r.raise_for_status()
            listing += r.json()
        picked = 0
        for item in listing:
            if picked == PER_REPO:
                break
            if len(item["parents"]) != 1:  # skip merge commits
                continue
            c = requests.get(item["url"], headers=github_headers(), timeout=10).json()
            changed = c["stats"]["total"]
            code_files = [f for f in c["files"] if Path(f["filename"]).suffix in LANGUAGES]
            risky = any(RISKY.search(line) for f in code_files for line in f.get("patch", "").splitlines()
                        if line.startswith("+"))
            if changed <= MAX_CHANGED and code_files and (name == "main" or risky):
                rows.append({"repo": repo, "sha": c["sha"], "changed_lines": changed,
                             "code_files": len(code_files)})
                picked += 1
    out = paths(name)[0]
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(len(rows), "commits written to", out.name)


def p95(values):
    values = sorted(values)
    return values[min(len(values) - 1, round(0.95 * (len(values) - 1)))]


def run(name):
    import models  # noqa: F401  registers the tables on Base
    from db import Base, SessionLocal, engine
    from main import AnalyzeRequest, analyze  # loads the model once, as the server does

    Base.metadata.create_all(engine)  # no-op when the Alembic migration already ran
    commits_csv, results_csv, summary_json = paths(name)
    commits = list(csv.DictReader(open(commits_csv, encoding="utf-8")))
    rows = []
    for c in commits:
        start = time.perf_counter()
        try:
            with SessionLocal() as db:  # same session the server gives each request
                r = analyze(AnalyzeRequest(repo=c["repo"], sha=c["sha"]), db)
            error = ""
        except Exception as e:  # keep going, the failure is part of the evidence
            r, error = {"timings": {}, "alerts": []}, f"{type(e).__name__}: {getattr(e, 'detail', e)}"
        total = time.perf_counter() - start
        t = r["timings"]
        rows.append({**c, "total_s": round(total, 2), "github_s": t.get("github_s"),
                     "semgrep_s": t.get("semgrep_s"), "model_s": t.get("model_s"),
                     "alerts": len(r["alerts"]), "risk_level": r.get("risk_level", ""),
                     "model_version": r.get("model_version", ""), "saved": r.get("analysis_id") is not None,
                     "error": error})
        print(rows[-1]["repo"], rows[-1]["sha"][:7], rows[-1]["total_s"], "s", error)

    with open(results_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    ok = [r for r in rows if not r["error"]]
    totals = [r["total_s"] for r in ok]
    part = lambda k: round(statistics.median(r[k] for r in ok), 2)
    summary = {
        "commits": len(rows), "failed": len(rows) - len(ok), "saved": sum(r["saved"] for r in ok),
        "alerts": sum(r["alerts"] for r in ok), "commits_with_alerts": sum(r["alerts"] > 0 for r in ok),
        "median_s": round(statistics.median(totals), 2), "p95_s": p95(totals),
        "median_github_s": part("github_s"), "median_semgrep_s": part("semgrep_s"), "median_model_s": part("model_s"),
        "limit_median_s": LIMIT_MEDIAN, "limit_p95_s": LIMIT_P95,
        "median_pass": statistics.median(totals) <= LIMIT_MEDIAN, "p95_pass": p95(totals) <= LIMIT_P95,
        "database": engine.url.get_backend_name(),
        "machine": {"os": platform.platform(), "cpu": platform.processor(), "python": platform.python_version()},
    }
    with_alerts = [r for r in ok if r["alerts"] > 0]
    if with_alerts:
        summary["median_model_s_with_alerts"] = round(statistics.median(r["model_s"] for r in with_alerts), 2)
    summary_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    {"select": select, "run": run}[sys.argv[1]](sys.argv[2] if len(sys.argv) > 2 else "main")
