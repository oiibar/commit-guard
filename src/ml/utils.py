from __future__ import annotations

import os
import random
from pathlib import Path
from typing import Any

import numpy as np
import yaml

ML_ROOT: Path = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH: Path = ML_ROOT / "configs" / "main.yaml"
DOCS_ROOT: Path = ML_ROOT.parents[1] / "docs" / "06_ml"


def set_seed(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)
    os.environ["PYTHONHASHSEED"] = str(seed)
    try:
        import torch
    except ImportError:
        return
    torch.manual_seed(seed)
    torch.cuda.manual_seed_all(seed)
    torch.backends.cudnn.deterministic = True
    torch.backends.cudnn.benchmark = False


def load_config(path: str | Path | None = None) -> dict[str, Any]:
    cfg_path = Path(path) if path is not None else DEFAULT_CONFIG_PATH
    with cfg_path.open("r", encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh)
    if not isinstance(cfg, dict):
        raise ValueError(f"Config at {cfg_path} is empty or not a mapping")
    return cfg


def ml_path(*parts: str) -> Path:
    return ML_ROOT.joinpath(*parts)


def data_dir(kind: str, cfg: dict[str, Any] | None = None) -> Path:
    if kind not in {"raw", "interim", "processed"}:
        raise ValueError(f"unknown data folder kind: {kind!r}")
    if cfg is not None and "paths" in cfg and kind in cfg["paths"]:
        p = ML_ROOT / cfg["paths"][kind]
    else:
        p = ML_ROOT / "data" / kind
    p.mkdir(parents=True, exist_ok=True)
    return p


def save_figure(fig: Any, name: str, takeaway: str, cfg: dict[str, Any] | None = None, *, phase: str) -> Path:
    import json

    dpi = int((cfg or {}).get("eda", {}).get("dpi", 150))
    fig_dir = docs_dir(phase) / "figures"
    fig_dir.mkdir(parents=True, exist_ok=True)
    out = fig_dir / name
    fig.savefig(out, dpi=dpi, bbox_inches="tight")
    tk_path = docs_dir() / "figures_takeaways.json"
    takeaways: dict[str, str] = {}
    if tk_path.exists():
        takeaways = json.loads(tk_path.read_text(encoding="utf-8"))
    takeaways[name] = takeaway
    tk_path.write_text(json.dumps(dict(sorted(takeaways.items())), indent=2, ensure_ascii=False) + "\n",
                       encoding="utf-8", newline="\n")
    print(f"[figure] {name}: {takeaway}")
    return out


def docs_dir(sub: str = "") -> Path:
    p = DOCS_ROOT / sub
    p.mkdir(parents=True, exist_ok=True)
    return p
