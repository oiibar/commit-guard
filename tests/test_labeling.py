import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src" / "backend"))
sys.path.insert(0, str(ROOT))

from diff_parser import deleted_lines, insertion_points
from src.ml.data.label_alerts import changed_old_lines, label_alert

# A fix that replaces a string-built SQL query with a parameterised one
SQL_FIX = "\n".join([
    "@@ -8,4 +8,4 @@ def login(cursor):",
    "     username = request.form['username']",
    "-    query = \"SELECT * FROM users WHERE name='%s'\" % username",
    "-    cursor.execute(query)",
    "+    query = \"SELECT * FROM users WHERE name=%s\"",
    "+    cursor.execute(query, (username,))",
    "     return cursor.fetchone()",
])

# A fix that only ADDS a check (nothing deleted)
ADD_ONLY_FIX = "\n".join([
    "@@ -20,3 +20,5 @@ def read(path):",
    "     base = '/srv/files'",
    "+    if '..' in path:",
    "+        abort(400)",
    "     return open(os.path.join(base, path)).read()",
])


def test_deleted_lines_are_old_file_numbers():
    assert deleted_lines(SQL_FIX) == [9, 10]


def test_add_only_fix_has_no_deleted_lines():
    assert deleted_lines(ADD_ONLY_FIX) == []


def test_insertion_point_is_line_before_new_code():
    assert insertion_points(ADD_ONLY_FIX) == [20]


def test_alert_on_changed_line_is_tp():
    assert label_alert(10, 10, changed_old_lines(SQL_FIX)) == 1


def test_alert_elsewhere_is_fp():
    assert label_alert(3, 3, changed_old_lines(SQL_FIX)) == 0


def test_multiline_alert_overlapping_change_is_tp():
    assert label_alert(7, 9, changed_old_lines(SQL_FIX)) == 1


def test_add_only_fix_strict_rule_gives_fp():
    # Known limitation: the vulnerable line 21 is untouched, so even with
    # insertion points it is FP unless window >= 1.
    changed = changed_old_lines(ADD_ONLY_FIX)
    assert label_alert(21, 21, changed) == 0
    assert label_alert(21, 21, changed, window=1) == 1


def test_alerts_for_file_maps_semgrep_json(monkeypatch=None):
    # Semgrep itself is replaced by a fixed JSON result so the mapping is tested offline
    import src.ml.data.label_alerts as la
    fake = [{"check_id": "python.lang.security.audit.formatted-sql-query", "start": {"line": 9},
             "end": {"line": 9}, "extra": {"severity": "ERROR", "message": "SQL", "lines": "q = ..."}},
            {"check_id": "python.lang.best-practice.open-never-closed", "start": {"line": 3},
             "end": {"line": 3}, "extra": {"severity": "WARNING", "message": "open", "lines": "f = open()"}}]
    original = la.run_semgrep
    la.run_semgrep = lambda *a, **k: fake
    try:
        row = {"file_change_id": "fc1", "hash": "abc", "repo_url": "r", "filename": "app/db.py",
               "code_before": "x\n" * 12, "diff": SQL_FIX, "msg": "Fix SQL injection"}
        out = la.alerts_for_file(row, rules="unused")
    finally:
        la.run_semgrep = original
    assert [a["label"] for a in out] == [1, 0]
    assert out[0]["rule_id"].endswith("formatted-sql-query")
