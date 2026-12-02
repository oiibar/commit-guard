import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import fetch_diff
from fetch_diff import fetch_commit, fetch_file, github_headers


class FakeResponse:
    # stands in for the answer of requests.get, so the tests need no internet
    content = b"print('hi')\n"

    def raise_for_status(self):
        pass

    def json(self):
        return {"sha": "abc123"}


def fake_get(calls):
    def get(url, headers=None, timeout=None):
        calls.append({"url": url, "headers": headers})
        return FakeResponse()
    return get


def test_no_token_means_no_header(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    assert github_headers() == {}


def test_empty_token_means_no_header(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "   ")
    assert github_headers() == {}


def test_token_goes_into_both_requests(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    calls = []
    monkeypatch.setattr(fetch_diff.requests, "get", fake_get(calls))

    fetch_commit("o", "n", "abc123")
    fetch_file("o", "n", "abc123", "app/db.py")

    assert [c["headers"] for c in calls] == [{"Authorization": "Bearer test-token"}] * 2
    assert calls[0]["url"] == "https://api.github.com/repos/o/n/commits/abc123"
    assert calls[1]["url"] == "https://raw.githubusercontent.com/o/n/abc123/app/db.py"