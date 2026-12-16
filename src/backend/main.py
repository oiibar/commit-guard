import logging
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Literal

import requests
from fastapi import Depends, FastAPI, HTTPException, Query, Response
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

import storage
from analyze import analysis_result, changed_files
from db import get_db
from fetch_diff import fetch_commit, fetch_file
from model import build_request, classify, risk_level
from scanner import files_to_scan, scan_files

log = logging.getLogger("commit_guard")

app = FastAPI(title="Commit Guard API")


class AnalyzeRequest(BaseModel):
    repo: str  # "owner/name", for example "oiibar/commit-guard"
    sha: str   # commit SHA, for example "610db04"
class FeedbackRequest(BaseModel):
    alert_id: int
    verdict: Literal["false_alarm", "correct"]

@app.get("/health")
def health(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
        database = "ok"
    except SQLAlchemyError:
        database = "unavailable"
    return {"status": "ok", "database": database}


@app.post("/analyze")
def analyze(request: AnalyzeRequest, db: Session = Depends(get_db)):
    parts = request.repo.split("/")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise HTTPException(status_code=400, detail="repo must look like owner/name")
    owner, name = parts

    # 1. GitHub: commit, then the full text of the files we will scan
    start = time.perf_counter()
    try:
        commit = fetch_commit(owner, name, request.sha)
        files = changed_files(commit)
        targets = files_to_scan(files)
        paths = [f["file"] for f in targets]

        def download(path):
            return fetch_file(owner, name, commit["sha"], path)

        # download up to 8 files at the same time instead of one by one
        with ThreadPoolExecutor(max_workers=8) as pool:
            texts = dict(zip(paths, pool.map(download, paths)))
    except requests.HTTPError as error:
        code = error.response.status_code
        if code == 404:
            raise HTTPException(status_code=404, detail="commit or file not found on GitHub (private repository? set GITHUB_TOKEN)")
        if code == 401:
            raise HTTPException(status_code=502, detail="GitHub token is invalid or expired, check GITHUB_TOKEN")
        if code in (403, 429) and error.response.headers.get("X-RateLimit-Remaining") == "0":
            raise HTTPException(status_code=429, detail="GitHub rate limit reached, set GITHUB_TOKEN or try later")
        raise HTTPException(status_code=502, detail=f"GitHub answered with error {code}")
    except requests.RequestException:
        raise HTTPException(status_code=502, detail="could not reach GitHub")
    github_s = time.perf_counter() - start

    # 2. Semgrep on those files, keep alerts on added lines
    start = time.perf_counter()
    try:
        alerts, semgrep_errors = scan_files(texts, targets)
    except RuntimeError as error:
        raise HTTPException(status_code=500, detail=str(error))
    semgrep_s = time.perf_counter() - start

    # 3. model: TP (real) or FP (false alarm) for every alert, then the risk level
    start = time.perf_counter()
    try:
        alerts, model_version, threshold = classify(build_request(request.repo, commit, alerts, texts))
    except RuntimeError as error:
        raise HTTPException(status_code=500, detail=str(error))
    model_s = time.perf_counter() - start

    timings = {"github_s": round(github_s, 2), "semgrep_s": round(semgrep_s, 2), "model_s": round(model_s, 2)}
    result = analysis_result(request.repo, commit, files, alerts, semgrep_errors, timings,
                             risk_level(alerts), model_version, threshold)

    try:
        saved = storage.save_analysis(db, result)
        return storage.analysis_dict(saved)
    except SQLAlchemyError:
        db.rollback()
        log.exception("could not save the analysis")
        return {**result, "analysis_id": None}

@app.get("/analyses")
def analyses(limit: int = Query(20, ge=1, le=100), offset: int = Query(0, ge=0),
             repo: str | None = None, db: Session = Depends(get_db)):
    return storage.list_analyses(db, limit=limit, offset=offset, repo=repo)


@app.get("/analyses/{analysis_id}")
def analysis(analysis_id: int, db: Session = Depends(get_db)):
    found = storage.get_analysis(db, analysis_id)
    if found is None:
        raise HTTPException(status_code=404, detail="analysis not found")
    return storage.analysis_dict(found)


@app.post("/feedback")
def feedback(request: FeedbackRequest, db: Session = Depends(get_db)):
    alert = storage.set_feedback(db, request.alert_id, request.verdict)
    if alert is None:
        raise HTTPException(status_code=404, detail="alert not found")
    return {"alert_id": alert.id, "verdict": alert.feedback.verdict}


@app.delete("/feedback/{alert_id}", status_code=204)
def undo_feedback(alert_id: int, db: Session = Depends(get_db)):
    if not storage.delete_feedback(db, alert_id):
        raise HTTPException(status_code=404, detail="no feedback for this alert")
    return Response(status_code=204)