from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pytest

ML_ROOT = Path(__file__).resolve().parents[1]
if str(ML_ROOT) not in sys.path:
    sys.path.insert(0, str(ML_ROOT))

import utils


def test_set_seed_makes_numpy_repeatable() -> None:
    utils.set_seed(54)
    a = np.random.rand(5)
    utils.set_seed(54)
    b = np.random.rand(5)
    utils.set_seed(67)
    c = np.random.rand(5)
    assert np.array_equal(a, b)
    assert not np.array_equal(a, c)


def test_set_seed_works_without_torch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "torch", None)
    utils.set_seed(20)


def test_load_config_has_expected_sections() -> None:
    cfg = utils.load_config()
    for key in ("seeds", "data", "split", "filters", "cleaning", "eda", "model", "paths"):
        assert key in cfg, f"missing section {key!r} in configs/main.yaml"
    assert cfg["seeds"] == [54, 67, 20, 89, 44]
    assert cfg["split"]["type"] == "project"
    assert sum(cfg["split"]["ratios"]) == pytest.approx(1.0)
    assert cfg["filters"]["max_files_per_commit"] == 30


def test_load_config_rejects_empty_file(tmp_path: Path) -> None:
    empty = tmp_path / "empty.yaml"
    empty.write_text("", encoding="utf-8")
    with pytest.raises(ValueError):
        utils.load_config(empty)


def test_ml_path_is_under_src_ml() -> None:
    p = utils.ml_path("configs", "main.yaml")
    assert p.is_absolute()
    assert p.parent.parent.name == "ml"
    assert p.exists()


def test_data_dir_rejects_unknown_kind() -> None:
    with pytest.raises(ValueError):
        utils.data_dir("final")
