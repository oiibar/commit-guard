import requests
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from analyze import analysis_result
from fetch_diff import fetch_commit

app = FastAPI(title="Commit Guard API")


class AnalyzeRequest(BaseModel):
    repo: str  # "owner/name", for example "oiibar/commit-guard"
    sha: str   # commit SHA, for example "610db04"


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/analyze")
def analyze(request: AnalyzeRequest):
    parts = request.repo.split("/")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise HTTPException(status_code=400, detail="repo must look like owner/name")
    owner, name = parts

    try:
        commit = fetch_commit(owner, name, request.sha)
    except requests.HTTPError as error:
        code = error.response.status_code
        if code == 404:
            raise HTTPException(status_code=404, detail="commit not found on GitHub")
        raise HTTPException(status_code=502, detail=f"GitHub answered with error {code}")
    except requests.RequestException:
        raise HTTPException(status_code=502, detail="could not reach GitHub")

    return analysis_result(request.repo, commit)