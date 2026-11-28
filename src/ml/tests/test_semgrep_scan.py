import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from labeling.semgrep_scan import cwe_ids, keep_security, split_result_path, strip_rule_prefix


def test_split_result_path():
    assert split_result_path("123/src/a.py") == (123, "src/a.py")
    assert split_result_path("45/tests/unit/tests/b.py") == (45, "tests/unit/tests/b.py")
    assert split_result_path("45\\src\\tests\\b.py") == (45, "src/tests/b.py")
    assert split_result_path("./7/x.js") == (7, "x.js")


def test_cwe_ids():
    assert cwe_ids("CWE-89: Improper Neutralization") == "CWE-89"
    assert cwe_ids(["CWE-79: XSS", "CWE-80: x", "CWE-79: dup"]) == "CWE-79;CWE-80"
    assert cwe_ids(None) == "" and cwe_ids([]) == ""


def test_strip_rule_prefix():
    assert strip_rule_prefix("rules.python.django.security.x") == "python.django.security.x"
    assert strip_rule_prefix("rules.php.lang.security.y") == "php.lang.security.y"
    with pytest.raises(AssertionError):
        strip_rule_prefix("other.rule")


def test_keep_security():
    doc = {"rules": [{"id": "a", "metadata": {"category": "security"}},
                     {"id": "b", "metadata": {"category": "best-practice"}}, {"id": "c"}]}
    assert [r["id"] for r in keep_security(doc)["rules"]] == ["a"]
    assert keep_security({"rules": [{"id": "b"}]}) is None
    assert keep_security({"foo": 1}) is None
