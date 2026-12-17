# Backend

FastAPI server of Commit Guard. It receives the repository and commit SHA from the browser extension, fetches the commit from the GitHub API, runs Semgrep on the changed files, asks the ML model which alerts are real, saves the result in PostgreSQL and returns the risk level and the alerts

## How `POST /analyze` works

```
repo + sha
  -> GitHub: commit message, changed files, patches          (fetch_diff.py)
  -> line numbers added by the commit                          (diff_parser.py, analyze.py)
  -> full text of the changed files in our 5 languages        (fetch_diff.py, scanner.py)
  -> Semgrep on these files, keep alerts on added lines        (scanner.py)
  -> model: TP (real) or FP (false alarm) for every alert      (model.py)
  -> risk level Low / Medium / High                            (model.py)
  -> save the analysis and its alerts in the database          (storage.py)
```

## Files

| File | What it does |
|---|---|
| `main.py` | FastAPI app: `GET /health`, `POST /analyze`, history and feedback endpoints; measures the time of each part |
| `fetch_diff.py` | GitHub REST API: `fetch_commit` (message, files, patches) and `fetch_file` (full text of a file after the commit) |
| `diff_parser.py` | Reads a patch and returns the line numbers added by the commit (from the `@@ -a,b +c,d @@` headers) |
| `analyze.py` | Builds the list of changed files with their added lines and the final answer |
| `scanner.py` | Chooses the files to scan, runs Semgrep in a temporary folder, keeps only alerts on added lines |
| `setup_rules.py` | Downloads the Semgrep rules used by the ML side and keeps the security rules (run once) |
| `model.py` | Builds the request for the model, calls it, adds label and confidence to each alert, computes the risk level |
| `demo_scan.py` | Quick check without GitHub: Semgrep, model and risk level on a small vulnerable file |
| `db.py` | Database connection: reads `DATABASE_URL`, creates the SQLAlchemy engine and one session per request (`get_db`) |
| `models.py` | SQLAlchemy tables: `analyses`, `alerts`, `feedback` |
| `storage.py` | All database queries: save an analysis, history, one analysis, set and delete feedback |
| `migrations/`, `alembic.ini` | Alembic migrations that create and update the tables |
| `docker-compose.yml` | PostgreSQL 16 for local development |
| `tests/` | pytest unit tests (25), no internet, no Semgrep and no PostgreSQL needed |

## Why we keep only alerts on added lines

Semgrep checks the whole file, so it also finds alerts in old code that the commit did not change. We keep only alerts that touch a line added by the commit. Example: for the header `@@ -10,3 +10,4 @@` with one deleted and two added lines, `added_lines()` returns `[11, 12]`. A deleted line does not increase the counter, because we count lines of the new version of the file

## Same Semgrep as in training

The model is trained on alerts from Semgrep 1.183.0 with the `semgrep-rules` commit pinned in `src/ml/configs/main.yaml` (641 security rules for Python, JavaScript, TypeScript, Java, PHP). The backend uses the same version and rules, otherwise the model would see a different kind of alert than it learned from

- Only the 5 languages of the training data are scanned; `node_modules/`, `vendor/`, `third_party/`, `.min.js` are skipped, as in training
- An empty `.semgrepignore` is written, otherwise Semgrep skips folders like `tests/` by default
- For speed, Semgrep loads only the rule folders for the languages in the commit, plus the 30 rule files with `generic` / `regex` rules (those run on every file)
- Rule ids look like in training, for example `python.lang.security.audit.subprocess-shell-true`

## The model

`model.py` calls `predict(request)` with the request format agreed with the ML side (`docs/06_ml/00_plan/Commit_Guard_ML_Backend_Integration.pdf`, section 3). `src/ml/predict.py` answers with the final XGBoost model (`b3-m-xgb-seed54`). If that file is missing, a dummy (`dummy-0.1`) marks every alert as TP with confidence 1.0, the same as baseline B1. How to connect, fields, threshold and limits: [docs/04_architecture/ml-backend-integration.md](../../docs/04_architecture/ml-backend-integration.md)

Risk level (only alerts labeled TP count): any `ERROR` -> High, any `WARNING` -> Medium, otherwise Low. This rule is a first proposal and can be changed by the team

## How to run

From the root of the repository:

```bash
pip install -r src/backend/requirements.txt
python -m pipx install semgrep==1.183.0
python src/backend/setup_rules.py
```

`setup_rules.py` should print `total: 641 rules`. The rules folder `src/backend/semgrep_rules/` is not committed (it is in `.gitignore`)

## Database

PostgreSQL stores every analysis, its alerts and the user's "False alarm" / "Correct" feedback (tables `analyses`, `alerts`, `feedback`). Docker Desktop must be running. From `src/backend`:

```powershell
docker compose up -d                       # PostgreSQL 16 on localhost:5433
$env:DATABASE_URL = "postgresql://commitguard:commitguard@localhost:5433/commitguard"
alembic upgrade head                       # create or update the tables
```

Without `DATABASE_URL` the backend uses a local SQLite file `commit_guard.db` (not committed). After changing `models.py`: `alembic revision --autogenerate -m "what changed"`, then `alembic upgrade head`

Port 5433 is used so it does not clash with a PostgreSQL installed directly on Windows (port 5432)

## Start the server

```powershell
cd src/backend
$env:DATABASE_URL = "postgresql://commitguard:commitguard@localhost:5433/commitguard"
$env:GITHUB_TOKEN = "your token"           # optional, raises the GitHub limit; never commit it
uvicorn main:app --reload
```

Open http://127.0.0.1:8000/docs, choose `POST /analyze` and send:

```json
{"repo": "oiibar/commit-guard", "sha": "d6e2153"}
```

Quick check without GitHub (from `src/backend`): `python demo_scan.py`. Expected: two ERROR alerts on line 4, both TP, risk level High

Get the changes of a commit in the terminal: `python src/backend/fetch_diff.py oiibar commit-guard 610db04`

## Answer of `POST /analyze`

| Field | Meaning |
|---|---|
| `analysis_id` | Id of the saved analysis (`null` if the database was not available) |
| `risk_level` | Low / Medium / High |
| `model_version`, `threshold` | Which model answered and its decision threshold |
| `alerts` | Semgrep alerts on added lines: `id` (database id, send it to `POST /feedback`), `alert_id`, `rule_id`, `file`, `start_line`, `end_line`, `severity`, `message`, `language`, `cwe`, `label` (TP / FP), `confidence`, `feedback` |
| `semgrep_errors` | Number of files Semgrep could not read |
| `timings` | Seconds spent on GitHub, Semgrep and the model |
| `files` | Every changed file with its status and added lines |
| `created_at` | When the analysis was saved (UTC) |

Errors: `400` wrong `repo` format, `404` commit or file not found on GitHub, `429` GitHub rate limit, `502` GitHub error, invalid token or no connection, `500` Semgrep or model problem (the message says what to do)

## Speed

On a Windows laptop Semgrep needs about 35-45 s even for a 4-line file, so almost all the time is Semgrep start-up, not the scan itself. The latency target (NFR-1: median up to 10 s) should be measured on the Linux server. Without a token, the GitHub API allows about 60 requests per hour

## Tests

```bash
python -m pytest src/backend/tests
```

Expected result: `25 passed`. The tests use small fake GitHub answers, fake Semgrep output and an in-memory SQLite database, so they work without internet, Semgrep and PostgreSQL

| File | What it checks |
|---|---|
| `test_diff_parser.py` | added line numbers from a patch |
| `test_analyze.py` | changed files and the answer format |
| `test_fetch_diff.py` | GitHub requests |
| `test_scanner.py` | which files are scanned, rule ids, only alerts on added lines, which rule files are loaded |
| `test_model.py` | request format, dummy model, wrong model answer is refused, risk level |
| `test_storage.py` | analysis is saved, history newest first, feedback and undo, 404 and 422 errors |

- VS Code (Pylance) may show "Import could not be resolved" for the imports in tests. It is only an editor warning, the tests still run

## Endpoints

| Method | Path | Answer | Status |
|---|---|---|---|
| GET | `/health` | `{"status": "ok", "database": "ok"}` | Done |
| POST | `/analyze` | Risk level and alerts for a commit, saved in the database | Done |
| GET | `/analyses` | History, newest first (`limit`, `offset`, `repo`) | Done |
| GET | `/analyses/{id}` | One saved analysis with its alerts and feedback | Done |
| POST | `/feedback` | Save "False alarm" / "Correct" for an alert: `{"alert_id": <id>, "verdict": "false_alarm"}` | Done |
| DELETE | `/feedback/{alert_id}` | Undo the feedback | Done |

## Next

- GitHub token for private repositories (never written to logs)
- Use the saved feedback to retrain the model