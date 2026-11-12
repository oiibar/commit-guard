from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "data"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import clean
import scope_filters as sf
import utils


@pytest.fixture()
def fcfg() -> dict:
    return {
        "change_type": "MODIFY",
        "semgrep_languages": ["Python", "Java"],
        "chosen_languages": [],
        "max_file_bytes": 1000,
        "vendored_patterns": [".min.js", "vendor/", "node_modules/"],
        "max_files_per_commit": 3,
        "project_share_cap": 0.5,
        "apply_project_cap": False,
    }


@pytest.fixture()
def meta() -> pd.DataFrame:
    rows = [
        (1, "h1", "r1", "a.py", "a.py", "a.py", "MODIFY", "Python", 100, 1, False, "kept"),
        (2, "h2", "r1", "b.py", None, "b.py", "ADD", "Python", 100, 1, True, "F1_modify"),
        (3, "h3", "r2", "c.py", "c.py", "c.py", "MODIFY", "Python", 100, 1, True, "F2_code_before"),
        (4, "h4", "r2", "d.rb", "d.rb", "d.rb", "MODIFY", "Ruby", 100, 1, False, "F3_semgrep_lang"),
        (5, "h5", "r3", "e.java", "e.java", "e.java", "MODIFY", "Java", 5000, 1, False, "F4_size"),
        (6, "h6", "r3", "f.py", "vendor/f.py", "vendor/f.py", "MODIFY", "Python", 100, 1, False, "F5_vendored"),
        (7, "h7", "r4", "g.py", "g.py", "g.py", "MODIFY", "Python", 100, 10, False, "F6_files_per_commit"),
        (8, "h8", "r4", "h.java", "h.java", "h.java", "MODIFY", "Java", 100, 2, False, "kept"),
    ]
    cols = ["file_change_id", "hash", "repo_url", "filename", "old_path", "new_path", "change_type",
            "programming_language", "code_bytes", "files_in_commit", "has_empty_code_before", "expected"]
    return pd.DataFrame(rows, columns=cols)


def test_filter_order_and_reasons(meta: pd.DataFrame, fcfg: dict) -> None:
    kept, waterfall, dropped = sf.apply_filters(meta.drop(columns="expected"), fcfg)
    got = dict(zip(dropped["file_change_id"], dropped["stage"]))
    for _, r in meta.iterrows():
        if r["expected"] == "kept":
            assert r["file_change_id"] in kept["file_change_id"].values
        else:
            assert got[r["file_change_id"]] == r["expected"]
    assert list(waterfall["stage"]) == ["F0_raw", "F1_modify", "F2_code_before", "F3_semgrep_lang",
                                        "F4_size", "F5_vendored", "F6_files_per_commit"]


def test_kept_plus_dropped_equals_original(meta: pd.DataFrame, fcfg: dict) -> None:
    kept, _, dropped = sf.apply_filters(meta.drop(columns="expected"), fcfg)
    assert len(kept) + len(dropped) == len(meta)
    assert not dropped["file_change_id"].duplicated().any()
    assert set(kept["file_change_id"]) | set(dropped["file_change_id"]) == set(meta["file_change_id"])


def test_waterfall_counts_monotone(meta: pd.DataFrame, fcfg: dict) -> None:
    _, waterfall, _ = sf.apply_filters(meta.drop(columns="expected"), fcfg)
    for col in ("commits", "files", "projects"):
        assert (waterfall[col].diff().dropna() <= 0).all()


def test_chosen_languages_adds_stage(meta: pd.DataFrame, fcfg: dict) -> None:
    fcfg["chosen_languages"] = ["Python"]
    kept, waterfall, dropped = sf.apply_filters(meta.drop(columns="expected"), fcfg)
    assert "F3b_chosen_lang" in list(waterfall["stage"])
    assert waterfall["stage"].tolist().index("F3b_chosen_lang") == waterfall["stage"].tolist().index("F3_semgrep_lang") + 1
    assert set(kept["programming_language"]) == {"Python"}
    assert dropped.set_index("file_change_id").loc[8, "stage"] == "F3b_chosen_lang"


def test_project_cap_applies_only_when_enabled(fcfg: dict) -> None:
    df = pd.DataFrame({
        "file_change_id": range(1, 6), "hash": [f"h{i}" for i in range(5)],
        "repo_url": ["big"] * 4 + ["small"], "filename": ["x.py"] * 5, "old_path": ["x.py"] * 5,
        "new_path": ["x.py"] * 5, "change_type": ["MODIFY"] * 5, "programming_language": ["Python"] * 5,
        "code_bytes": [10] * 5, "files_in_commit": [1] * 5, "has_empty_code_before": [False] * 5,
    })
    kept, _, dropped = sf.apply_filters(df, fcfg)
    assert len(kept) == 5
    fcfg["apply_project_cap"] = True
    kept, _, dropped = sf.apply_filters(df, fcfg)
    assert set(dropped["stage"]) == {"F7_project_cap"} and len(kept) == 1


def test_is_vendored_patterns() -> None:
    s = pd.Series(["lib/app.min.js", "src\\Vendor\\x.php", "node_modules/a/b.js", "src/minjs/app.js", "ok.py", None])
    got = sf.is_vendored(s, [".min.js", "vendor/", "node_modules/"]).tolist()
    assert got == [True, True, True, False, False, False]


def test_normalise_and_hash_ignore_whitespace() -> None:
    a = "def f(x):\n    return x\n"
    b = "def f(x):\r\n\r\n\treturn   x\r\n"
    c = "def f(x):\n    return x + 1\n"
    assert clean.normalise_code(a) == clean.normalise_code(b) == "def f(x): return x"
    assert clean.code_hash(a) == clean.code_hash(b)
    assert clean.code_hash(a) != clean.code_hash(c)
    assert len(clean.code_hash(a)) == 40


def test_token_ids_and_jaccard() -> None:
    a = clean.token_ids("int x = y + z;")
    b = clean.token_ids("z + y = x int")
    c = clean.token_ids("float q = w;")
    assert clean.jaccard(a, b) == 1.0
    assert clean.jaccard(a, c) == pytest.approx(0.0)
    assert clean.jaccard(a, c) == clean.jaccard(c, a)
    assert clean.jaccard(np.zeros(0, np.uint32), np.zeros(0, np.uint32)) == 0.0


def test_binary_and_utf8_detection() -> None:
    assert clean.is_binary("abc\x00def")
    assert not clean.is_binary("print('hi')\n")
    assert clean.utf8_ok("héllo")
    assert not clean.utf8_ok("bad \udcff surrogate")


def _frame(rows: list[tuple]) -> pd.DataFrame:
    cols = ["file_change_id", "hash", "repo_url", "repo_urls_all", "n_repos_for_hash", "filename",
            "programming_language", "author_date"]
    return pd.DataFrame(rows, columns=cols)


def test_g1_exact_duplicates_keeps_lowest_id() -> None:
    df = _frame([(1, "h", "r", "r", 1, "a.py", "Python", "2020"),
                 (2, "h", "r", "r", 1, "a.py", "Python", "2020"),
                 (3, "h", "r", "r", 1, "b.py", "Python", "2020")])
    dl = clean.DropLog(df)
    clean.g1_exact_duplicates(dl)
    assert dl.dropped_df()["file_change_id"].tolist() == [2]
    assert sorted(dl.df["file_change_id"]) == [1, 3]


def test_g2_fork_rule_prefers_most_stars() -> None:
    df = _frame([(1, "h", "fork/a", "fork/a;main/b", 2, "x.py", "Python", "2020"),
                 (2, "h", "main/b", "fork/a;main/b", 2, "x.py", "Python", "2020"),
                 (3, "h", "fork/a", "fork/a;main/b", 2, "y.py", "Python", "2020")])
    dl = clean.DropLog(df)
    changed = clean.g2_forks(dl, {"fork/a": 3, "main/b": 500})
    assert set(dl.df["repo_url"]) == {"main/b"}
    assert changed == 2
    assert dl.dropped_df()["file_change_id"].tolist() == [2]


def test_g3_near_duplicates_cluster_and_keep_lowest_id() -> None:
    base = " ".join(f"tok{i}" for i in range(100))
    texts = {1: base, 2: base + "\n", 3: base + " extra1 extra2", 4: "completely different code here"}
    df = _frame([(i, f"h{i}", "r", "r", 1, f"{i}.py", "Python", "2020") for i in texts])
    hashes = pd.Series({i: clean.code_hash(t) for i, t in texts.items()})
    tokens = {i: clean.token_ids(t) for i, t in texts.items()}
    ccfg = {"jaccard_threshold": 0.9, "minhash_num_perm": 64, "bruteforce_max_group": 300,
            "random_pairs_for_histogram": 5}
    dl = clean.DropLog(df)
    pairs, clusters, stats = clean.g3_near_duplicates(dl, hashes, tokens, ccfg, np.random.default_rng(0))
    d = dl.dropped_df().set_index("file_change_id")["stage"]
    assert d.loc[2] == "G3a_same_hash"
    assert d.loc[3] == "G3b_jaccard"
    assert sorted(dl.df["file_change_id"]) == [1, 4]
    assert set(clusters["file_change_id"]) == {1, 3} and clusters["cluster_id"].nunique() == 1
    assert (pairs["source"] == "candidate").sum() == 3
    assert pairs.loc[(pairs.id_a == 1) & (pairs.id_b == 3), "jaccard"].iloc[0] == pytest.approx(100 / 102)


def test_g4_broken_rows() -> None:
    df = _frame([(i, f"h{i}", "r", "r", 1, f"{i}.py", "Python", "2020") for i in range(1, 5)])
    flags = pd.DataFrame({"file_change_id": [1, 2, 3, 4], "has_empty_diff": [True, False, False, False],
                          "binary": [True, True, False, False], "utf8_ok": [False, True, False, True]})
    dl = clean.DropLog(df)
    clean.g4_broken(dl, flags)
    d = dl.dropped_df().set_index("file_change_id")["stage"]
    assert d.loc[1] == "G4_no_diff" and d.loc[2] == "G4_binary" and d.loc[3] == "G4_not_utf8"
    assert dl.df["file_change_id"].tolist() == [4]


def test_cleaning_invariant_end_to_end() -> None:
    df = _frame([(1, "h", "r", "r", 1, "a.py", "Python", "2020"),
                 (2, "h", "r", "r", 1, "a.py", "Python", "2020"),
                 (3, "h2", "r", "r", 1, "b.py", "Python", "2020"),
                 (4, "h3", "r", "r", 1, "c.py", "Python", "2020")])
    dl = clean.DropLog(df)
    clean.g1_exact_duplicates(dl)
    clean.g2_forks(dl, {})
    flags = pd.DataFrame({"file_change_id": [1, 3, 4], "has_empty_diff": [False, True, False],
                          "binary": [False] * 3, "utf8_ok": [True] * 3})
    clean.g4_broken(dl, flags)
    dropped = dl.dropped_df()
    assert len(dl.df) + len(dropped) == len(df)
    assert not dropped["file_change_id"].duplicated().any()


def test_real_config_filter_section_is_consistent() -> None:
    cfg = utils.load_config()
    f = cfg["filters"]
    assert f["change_type"].endswith("MODIFY")
    assert set(f["candidate_languages"]) <= set(f["semgrep_languages"])
    assert set(f.get("chosen_languages") or []) <= set(f["semgrep_languages"])
    assert 0 < cfg["cleaning"]["jaccard_threshold"] <= 1
    assert cfg["eda"]["tsne_max_points"] <= 3000
