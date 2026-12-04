from __future__ import annotations

import argparse
import json
import shutil
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from sklearn.metrics import average_precision_score

ML_ROOT = Path(__file__).resolve().parents[1]
if str(ML_ROOT) not in sys.path:
    sys.path.insert(0, str(ML_ROOT))

import utils

STAGE = "[models/train_codebert]"
CFG = utils.load_config()
M = CFG["model"]
VARIANTS = ["V0", "V1", "V2", "V3", "control"]
LABEL = {"FP": 0, "TP": 1}


def log(msg: str) -> None:
    print(f"{STAGE} {msg}", flush=True)


def control(v2: pd.DataFrame, commit, seed: int) -> pd.DataFrame:
    """Step 7.6: V2 with `[DIFF]` and `[MSG]` taken from an alert of another commit in the same split; `[FUNC]` stays."""
    if not v2.text_b.str.contains(" [DIFF] ", regex=False).all():
        raise ValueError("every V2 text_b must hold a [DIFF] part")
    rng = np.random.default_rng(seed)
    commit, split = np.asarray(commit), v2.split.to_numpy()
    donor = np.arange(len(v2))
    for s in pd.unique(split):
        idx = np.flatnonzero(split == s)
        if len(set(commit[idx])) < 2:
            raise ValueError(f"split {s} has one commit, nothing to swap with")
        d = rng.permutation(idx)
        for _ in range(1000):
            bad = commit[d] == commit[idx]
            if not bad.any():
                break
            d[bad] = rng.choice(idx, int(bad.sum()))
        if bad.any():
            raise ValueError(f"could not find another commit for {int(bad.sum())} alerts in {s}")
        donor[idx] = d
    parts = v2.text_b.str.partition(" [DIFF] ")
    return v2.assign(text_b=parts[0].to_numpy() + " [DIFF] " + parts[2].to_numpy()[donor])


def load(variant: str, processed: Path, interim: Path) -> pd.DataFrame:
    if variant != "control":
        return pd.read_parquet(processed / f"inputs_{variant}.parquet")
    v2 = pd.read_parquet(processed / "inputs_V2.parquet")
    commits = pd.read_parquet(interim / "alerts_labeled.parquet", columns=["alert_id", "hash"]).set_index("alert_id").hash
    return control(v2, v2.alert_id.map(commits).to_numpy(), M["control_seed"])


def subset(df: pd.DataFrame, limit: int) -> pd.DataFrame:
    return df.groupby(["split", "label"], sort=False).head(limit // 2)


def class_weights(y, power: float) -> torch.Tensor:
    y = np.asarray(y)
    return torch.tensor([1.0, float((y == 0).sum() / (y == 1).sum()) ** power], dtype=torch.float32)


class Pairs(torch.utils.data.Dataset):
    def __init__(self, df: pd.DataFrame, tok, max_len: int):
        self.enc = tok(df.text_a.tolist(), df.text_b.tolist(), truncation="longest_first", max_length=max_len)
        self.y = df.label.map(LABEL).tolist()

    def __len__(self) -> int:
        return len(self.y)

    def __getitem__(self, i: int) -> dict:
        return {**{k: v[i] for k, v in self.enc.items()}, "labels": self.y[i]}


def prob(logits) -> np.ndarray:
    return torch.softmax(torch.as_tensor(logits, dtype=torch.float32), -1)[:, 1].numpy()


def train(df: pd.DataFrame, a: argparse.Namespace, name: str, results: Path) -> dict:
    from transformers import (AutoModelForSequenceClassification, AutoTokenizer, DataCollatorWithPadding,
                              EarlyStoppingCallback, Trainer, TrainingArguments)
    utils.set_seed(a.seed)
    smoke = a.stage == "smoke"
    tr = df[df.split == "train"]
    if a.shuffle_labels:
        tr = tr.assign(label=tr.label.sample(frac=1, random_state=a.seed).to_numpy())
    splits = ["val", "test"] if a.stage == "run" and not a.shuffle_labels else ["val"]
    tok = AutoTokenizer.from_pretrained(M["name"])
    ds = {"train": Pairs(tr, tok, a.max_len), **{s: Pairs(df[df.split == s], tok, a.max_len) for s in splits}}
    cw = class_weights(ds["train"].y, a.cw_power)
    log(f"{name}: class weights {cw.tolist()}; TP share " + ", ".join(
        f"{s} {np.mean(ds[s].y):.4f}" for s in ds))
    model = AutoModelForSequenceClassification.from_pretrained(M["name"], num_labels=2)
    ckpt = results / "checkpoints" / name
    args = TrainingArguments(
        output_dir=str(ckpt), learning_rate=a.lr, num_train_epochs=a.epochs,
        per_device_train_batch_size=M["batch_size"], per_device_eval_batch_size=M["eval_batch_size"],
        weight_decay=M["weight_decay"], warmup_steps=M["warmup"], eval_strategy="epoch", logging_strategy="epoch",
        save_strategy="no" if smoke else "epoch", load_best_model_at_end=not smoke, metric_for_best_model="pr_auc",
        greater_is_better=True, save_total_limit=1, save_only_model=True, seed=a.seed, data_seed=a.seed,
        fp16=torch.cuda.is_available(), report_to="none")
    trainer = Trainer(
        model=model, args=args, train_dataset=ds["train"], eval_dataset=ds["val"], processing_class=tok,
        data_collator=DataCollatorWithPadding(tok),
        compute_loss_func=lambda out, labels, num_items_in_batch=None: torch.nn.functional.cross_entropy(
            out.logits, labels, weight=cw.to(out.logits.device)),
        compute_metrics=lambda p: {"pr_auc": float(average_precision_score(p.label_ids, prob(p.predictions)))},
        callbacks=[] if smoke else [EarlyStoppingCallback(early_stopping_patience=M["patience"])])
    start = time.time()
    trainer.train()
    hist = trainer.state.log_history
    val_curve = [h["eval_pr_auc"] for h in hist if "eval_pr_auc" in h]
    meta = {"name": name, "variant": a.variant, "seed": a.seed, "stage": a.stage, "lr": a.lr, "max_len": a.max_len,
            "cw_power": a.cw_power, "class_weights": cw.tolist(), "epochs_max": a.epochs, "limit": a.limit,
            "shuffled_labels": a.shuffle_labels, "epochs_run": len(val_curve),
            "best_epoch": int(np.argmax(val_curve)) + 1, "val_pr_auc_by_epoch": val_curve,
            "train_loss": [h["loss"] for h in hist if "loss" in h],
            "tp_share": {s: float(np.mean(ds[s].y)) for s in ds}, "rows": {s: len(ds[s]) for s in ds},
            "device": torch.cuda.get_device_name(0) if torch.cuda.is_available() else "cpu",
            "torch": torch.__version__, "transformers": __import__("transformers").__version__}
    out = results / "scores"
    out.mkdir(parents=True, exist_ok=True)
    for s in splits:
        part = df[df.split == s]
        pd.DataFrame({"alert_id": part.alert_id.to_numpy(), "y": ds[s].y,
                      "score": prob(trainer.predict(ds[s]).predictions)}).to_parquet(out / f"{name}_{s}.parquet")
    if a.stage == "tune":
        meta["train_pr_auc"] = float(average_precision_score(ds["train"].y, prob(trainer.predict(ds["train"]).predictions)))
    meta["wall_s"] = round(time.time() - start, 1)
    if a.stage == "run" and a.variant in M["save_variants"] and not a.shuffle_labels:
        trainer.save_model(str(results / "models" / name))
        meta["model_dir"] = str(results / "models" / name)
    shutil.rmtree(ckpt, ignore_errors=True)
    (out / f"{name}_meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8", newline="\n")
    log(f"{name}: best val PR-AUC {max(val_curve):.4f} at epoch {meta['best_epoch']}, {meta['wall_s']} s")
    return meta


def read_val(path: Path) -> pd.DataFrame:
    assert path.name.endswith("_val.parquet"), f"selection must not open {path.name}"
    return pd.read_parquet(path)


def tuning_table(scores: Path) -> pd.DataFrame:
    rows = []
    for p in sorted(scores.glob("V3_lr*_seed*_meta.json")):
        m = json.loads(p.read_text(encoding="utf-8"))
        val = read_val(scores / f"{m['name']}_val.parquet")
        rows.append({k: m[k] for k in ("lr", "cw_power", "max_len", "seed", "epochs_run", "best_epoch", "train_pr_auc")}
                    | {"train_loss_last": m["train_loss"][-1],
                       "val_pr_auc": float(average_precision_score(val.y, val.score))})
    return pd.DataFrame(rows)


def select(results: Path) -> None:
    scores = results / "scores"
    t = tuning_table(scores)
    t.to_csv(results / "codebert_tuning.csv", index=False)
    grid = t[t.max_len == M["tune_max_len"]]
    best = grid.loc[grid.val_pr_auc.idxmax()]
    edge = [k for k in ("lr", "cw_power") if best[k] in (min(M["tune_grid"][k]), max(M["tune_grid"][k]))
            and best[k] in (grid[k].min(), grid[k].max())]
    shuffled = {p.name: float(average_precision_score(v.y, v.score))
                for p in sorted(scores.glob("V3_shuffled_seed*_val.parquet")) for v in [read_val(p)]}
    log(t.sort_values("val_pr_auc", ascending=False).to_string(index=False))
    log(f"best: lr {best.lr:g}, cw_power {best.cw_power:g}, val PR-AUC {best.val_pr_auc:.4f}; "
        f"at grid edge: {edge or 'none'}; shuffled: {shuffled or 'not run'}")


def main(argv=None, processed: Path | None = None, interim: Path | None = None, results: Path | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--variant", choices=VARIANTS, default="V3")
    ap.add_argument("--stage", choices=["smoke", "tune", "run", "select"], required=True)
    ap.add_argument("--seed", type=int, default=M["tune_seed"])
    ap.add_argument("--lr", type=float)
    ap.add_argument("--max-len", type=int)
    ap.add_argument("--cw-power", type=float)
    ap.add_argument("--epochs", type=int)
    ap.add_argument("--limit", type=int)
    ap.add_argument("--shuffle-labels", action="store_true")
    a = ap.parse_args(argv)
    results = results or utils.ml_path(CFG["paths"]["results"])
    if a.stage == "select":
        return select(results)
    s = M["smoke"] if a.stage == "smoke" else {}
    a.lr = a.lr or s.get("lr", M["lr"])
    a.max_len = a.max_len or s.get("max_len", M["tune_max_len"] if a.stage == "tune" else M["max_len"])
    a.cw_power = M["cw_power"] if a.cw_power is None else a.cw_power
    a.epochs = a.epochs or s.get("epochs", M["epochs"])
    a.limit = a.limit or s.get("limit")
    tag = {"smoke": "smoke", "tune": f"lr{a.lr:g}_cw{a.cw_power:g}_len{a.max_len}"}.get(
        a.stage, "shuffled" if a.shuffle_labels else "final")
    df = load(a.variant, processed or utils.data_dir("processed", CFG), interim or utils.data_dir("interim", CFG))
    if a.limit:
        df = subset(df, a.limit)
    train(df, a, f"{a.variant}_{tag}_seed{a.seed}", results)


if __name__ == "__main__":
    main()
