import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from analyze import analysis_result, changed_files

# a small fake answer of the GitHub API, so the tests work without internet
FAKE_COMMIT = {
    "sha": "abc123",
    "commit": {"message": "Fix SQL injection in login"},
    "files": [
        {
            "filename": "app/db.py",
            "status": "modified",
            "patch": "@@ -10,3 +10,4 @@\n x = 1\n-return None\n+query = q\n+return run(query)\n y = 2",
        },
        {
            "filename": "logo.png",
            "status": "added",
        },
    ],
}


def test_changed_files_gives_added_lines_per_file():
    files = changed_files(FAKE_COMMIT)
    assert files[0] == {"file": "app/db.py", "status": "modified", "added_lines": [11, 12], "has_patch": True}


def test_file_without_patch_has_no_added_lines():
    files = changed_files(FAKE_COMMIT)
    assert files[1] == {"file": "logo.png", "status": "added", "added_lines": [], "has_patch": False}


def test_analysis_result_has_commit_info():
    result = analysis_result("owner/name", FAKE_COMMIT, changed_files(FAKE_COMMIT))
    assert result["repo"] == "owner/name"
    assert result["sha"] == "abc123"
    assert result["message"] == "Fix SQL injection in login"
    assert len(result["files"]) == 2
    assert result["alerts"] == []
