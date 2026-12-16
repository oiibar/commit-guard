import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import main
from db import Base, get_db

FAKE_RESULT = {
    "repo": "owner/name", "sha": "abc123", "message": "Fix SQL injection\n\nmore text",
    "risk_level": "High", "model_version": "dummy-0.1", "threshold": 0.5,
    "alerts": [{"alert_id": "a1", "rule_id": "python.sql", "file": "app/db.py", "start_line": 11,
                "end_line": 11, "severity": "ERROR", "message": "sql", "language": "python",
                "cwe": ["CWE-89"], "label": "TP", "confidence": 1.0}],
    "semgrep_errors": 0, "timings": {}, "files": [],
}


@pytest.fixture
def client(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)

    def test_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    main.app.dependency_overrides[get_db] = test_db
    monkeypatch.setattr(main, "fetch_commit", lambda o, n, s: {"sha": "abc123", "commit": {"message": ""}, "files": []})
    monkeypatch.setattr(main, "analysis_result", lambda *args: FAKE_RESULT)
    yield TestClient(main.app)
    main.app.dependency_overrides.clear()


def test_analyze_saves_analysis_and_alerts(client):
    answer = client.post("/analyze", json={"repo": "owner/name", "sha": "abc123"}).json()
    assert answer["analysis_id"] == 1
    assert answer["alerts"][0]["id"] == 1
    assert answer["alerts"][0]["feedback"] is None


def test_history_is_newest_first(client):
    client.post("/analyze", json={"repo": "owner/name", "sha": "abc123"})
    client.post("/analyze", json={"repo": "owner/name", "sha": "abc123"})
    history = client.get("/analyses").json()
    assert [h["analysis_id"] for h in history] == [2, 1]
    assert history[0]["title"] == "Fix SQL injection"
    assert history[0]["alerts"] == 1


def test_feedback_then_undo(client):
    alert_id = client.post("/analyze", json={"repo": "owner/name", "sha": "abc123"}).json()["alerts"][0]["id"]
    assert client.post("/feedback", json={"alert_id": alert_id, "verdict": "false_alarm"}).status_code == 200
    assert client.get("/analyses/1").json()["alerts"][0]["feedback"] == "false_alarm"
    assert client.delete(f"/feedback/{alert_id}").status_code == 204
    assert client.get("/analyses/1").json()["alerts"][0]["feedback"] is None


def test_feedback_for_unknown_alert_is_404(client):
    assert client.post("/feedback", json={"alert_id": 99, "verdict": "false_alarm"}).status_code == 404


def test_wrong_verdict_is_422(client):
    assert client.post("/feedback", json={"alert_id": 1, "verdict": "maybe"}).status_code == 422