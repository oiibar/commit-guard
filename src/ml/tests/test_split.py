from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import pytest

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "data"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import split
import utils

SPLIT_FILE = utils.ml_path("data", "processed", "split_v1.parquet")


def toy() -> pd.DataFrame:
    return pd.DataFrame({
        "repo_url": ["https://github.com/a/x", "https://github.com/b/fork", "https://github.com/c/y",
                     "https://github.com/d/z", "https://github.com/e/w", "https://github.com/f/v"],
        "repo_urls_all": ["https://github.com/a/x", "https://github.com/A/X;https://github.com/b/fork",
                          "https://github.com/c/y", "https://github.com/d/z", "https://github.com/e/w",
                          "https://github.com/f/v"],
        "cve_ids": ["CVE-1", "CVE-2", "CVE-3;CVE-4", "CVE-4", "CVE-5", "CVE-6"],
        "hash": list("abcdef"),
        "code_hash": ["k1", "k2", "k3", "k4", "k5", "k5"],
    })


def test_groups_join_forks_shared_cves_and_identical_code():
    g = split.group_ids(toy())
    assert g[0] == g[1]
    assert g[2] == g[3]
    assert g[4] == g[5]
    assert len({g[0], g[2], g[4]}) == 3


def test_leaks_finds_a_repo_on_both_sides():
    df = toy().assign(group_id=[0, 0, 1, 1, 2, 2], split=["train", "train", "val", "val", "test", "test"])
    assert split.leaks(df).empty
    df.loc[1, "split"] = "test"
    assert set(split.leaks(df).key) >= {"group_id", "url"}


@pytest.fixture(scope="module")
def real() -> pd.DataFrame:
    if not SPLIT_FILE.exists():
        pytest.skip("split_v1.parquet not built")
    df = split.load(utils.data_dir("interim"))
    s = pd.read_parquet(SPLIT_FILE)
    assert s.alert_id.is_unique and len(s) == len(df)
    return df.merge(s, on="alert_id", validate="one_to_one")


def test_every_alert_has_one_group_and_split(real):
    assert real.group_id.notna().all()
    assert set(real.split) == set(split.SPLITS)
    assert real.groupby("group_id").split.nunique().max() == 1


@pytest.mark.parametrize("col", ["split", "split_time"])
def test_no_key_in_two_splits(real, col):
    assert split.leaks(real, col).empty


def test_moving_one_repo_breaks_the_split(real):
    repo = real[real.split == "val"].repo_url.iloc[0]
    broken = real.copy()
    broken.loc[broken.repo_url == repo, "split"] = "test"
    broken.loc[broken.index[(broken.repo_url == repo)][:1], "split"] = "val"
    assert not split.leaks(broken).empty


def test_split_sizes_and_tp_share_within_tolerance(real):
    cfg = utils.load_config()
    assert split.seed_check(real, real.split, cfg)["ok"]


def test_time_view_drops_only_train_rows_whose_group_is_in_time_test(real):
    test_groups = set(real.group_id[real.split_time == "test"])
    assert real[real.split_time == "dropped"].group_id.isin(test_groups).all()
    assert not real[real.split_time == "train"].group_id.isin(test_groups).any()
