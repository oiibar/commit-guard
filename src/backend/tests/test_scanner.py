import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scanner import alerts_on_added_lines, clean_rule_id, files_to_scan, language_of

FILES = [
    {"file": "app/db.py", "status": "modified", "added_lines": [11, 12], "has_patch": True},
    {"file": "README.md", "status": "modified", "added_lines": [3], "has_patch": True},
    {"file": "static/jquery.min.js", "status": "added", "added_lines": [1], "has_patch": True},
    {"file": "old.php", "status": "removed", "added_lines": [], "has_patch": True},
]

# a small fake Semgrep JSON output, so the tests work without Semgrep
SEMGREP_OUTPUT = {
    "results": [
        {   # on added line 11 -> keep
            "check_id": "C:.Users.me.semgrep_rules.python.lang.security.audit.formatted-sql-query",
            "path": "./app/db.py",
            "start": {"line": 11}, "end": {"line": 11},
            "extra": {"severity": "ERROR", "message": "Possible SQL injection"},
        },
        {   # old code on line 5, the commit did not touch it -> drop
            "check_id": "semgrep_rules.python.lang.security.audit.eval-detected",
            "path": "app/db.py",
            "start": {"line": 5}, "end": {"line": 5},
            "extra": {"severity": "WARNING", "message": "eval"},
        },
        {   # lines 9-11, overlaps added line 11 -> keep
            "check_id": "semgrep_rules.python.flask.security.injection.ssrf",
            "path": "app\\db.py",
            "start": {"line": 9}, "end": {"line": 11},
            "extra": {"severity": "WARNING", "message": "SSRF"},
        },
    ],
    "errors": [],
}


def test_language_of():
    assert language_of("app/db.py") == "python"
    assert language_of("web/App.TSX") == "typescript"
    assert language_of("README.md") is None


def test_files_to_scan_skips_other_languages_vendored_and_removed():
    assert [f["file"] for f in files_to_scan(FILES)] == ["app/db.py"]


def test_clean_rule_id_removes_rules_folder_path():
    rid = "C:.Users.me.semgrep_rules.python.lang.security.audit.formatted-sql-query"
    assert clean_rule_id(rid) == "python.lang.security.audit.formatted-sql-query"


def test_only_alerts_on_added_lines_are_kept():
    alerts = alerts_on_added_lines(SEMGREP_OUTPUT, FILES)
    assert [a["rule_id"] for a in alerts] == [
        "python.lang.security.audit.formatted-sql-query",
        "python.flask.security.injection.ssrf",
    ]
    assert alerts[0] == {
        "alert_id": "a1",
        "rule_id": "python.lang.security.audit.formatted-sql-query",
        "file": "app/db.py",
        "start_line": 11,
        "end_line": 11,
        "severity": "ERROR",
        "message": "Possible SQL injection",
        "language": "python",
    }
    assert alerts[1]["alert_id"] == "a2"
