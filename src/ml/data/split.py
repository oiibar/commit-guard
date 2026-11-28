"""Phase 4: group-based train/val/test split, a time-based check view, and docs/06_ml/03_split_inputs/split_report.md."""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "labeling"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import utils
from report import pct, table

STAGE = "[data/split]"
PHASE = "03_split_inputs"
SPLITS = ["train", "val", "test"]


def log(msg: str) -> None:
    print(f"{STAGE} {msg}", flush=True)


def load(interim: Path) -> pd.DataFrame:
    alerts = pd.read_parquet(interim / "alerts_labeled.parquet",
                             columns=["alert_id", "file_change_id", "hash", "repo_url", "language", "label"])
    files = pd.read_parquet(interim / "files_clean.parquet",
                            columns=["file_change_id", "repo_urls_all", "cve_ids", "author_date", "code_hash"])
    df = alerts.merge(files, on="file_change_id", how="left", validate="many_to_one")
    assert len(df) == len(alerts) and df.code_hash.notna().all(), "alert without a file row"
    return df


def urls(df: pd.DataFrame) -> pd.Series:
    raw = (df.repo_url + ";" + df.repo_urls_all.fillna("")).str.lower().str.split(";")
    return raw.map(lambda us: [re.sub(r"^\w+://(www\.)?|/+$|\.git$", "", u.strip()).rstrip("/") for u in us])


def cves(df: pd.DataFrame) -> pd.Series:
    return df.cve_ids.fillna("").str.split(";")


def group_ids(df: pd.DataFrame) -> pd.Series:
    parent: dict[str, str] = {}

    def find(k: str) -> str:
        while parent.setdefault(k, k) != k:
            parent[k] = parent[parent[k]]
            k = parent[k]
        return k

    row_keys = [[f"u:{u.strip()}" for u in us if u.strip()] + [f"c:{c.strip()}" for c in cs if c.strip()]
                + [f"h:{h}", f"x:{x}"] for us, cs, h, x in zip(urls(df), cves(df), df.hash, df.code_hash)]
    for ks in row_keys:
        for k in ks[1:]:
            parent[find(k)] = find(ks[0])
    roots = [find(ks[0]) for ks in row_keys]
    return pd.Series(pd.factorize(pd.Series(roots), sort=True)[0], index=df.index, name="group_id")


def leaks(df: pd.DataFrame, split_col: str = "split") -> pd.DataFrame:
    """Keys (group, repo, fork url, CVE, commit hash, code_hash) that occur in more than one split."""
    d = df[df[split_col].isin(SPLITS)]
    long = [pd.DataFrame({"split": d[split_col], "key": k, "value": d[k].astype(str)})
            for k in ("group_id", "repo_url", "hash", "code_hash")]
    long += [pd.DataFrame({"split": d[split_col], "key": k, "value": s}).explode("value")
             for k, s in (("url", urls(d)), ("cve", cves(d)))]
    k = pd.concat(long)
    k = k[k.value.str.strip() != ""]
    n = k.groupby(["key", "value"]).split.nunique()
    return n[n > 1].reset_index()


def assign(df: pd.DataFrame, ratios: list[float], seed: int) -> pd.Series:
    sizes = df.label.isin(["TP", "FP"]).groupby(df.group_id).sum()
    order = np.random.default_rng(seed).permutation(sizes.index.to_numpy())
    target = np.array(ratios) * sizes.sum()
    have = np.zeros(len(SPLITS))
    to_split = {}
    for g in order:
        i = int(np.argmax(target - have))
        to_split[g] = SPLITS[i]
        have[i] += sizes[g]
    return df.group_id.map(to_split).rename("split")


def seed_check(df: pd.DataFrame, split: pd.Series, cfg: dict) -> dict:
    b = df.label.isin(["TP", "FP"])
    share = split[b].value_counts(normalize=True).reindex(SPLITS, fill_value=0)
    tp = (df.label[b] == "TP").groupby(split[b]).mean().reindex(SPLITS)
    tp_all = (df.label[b] == "TP").mean()
    langs = df.language[b].groupby(split[b]).nunique().reindex(SPLITS, fill_value=0)
    ok = (bool((abs(share - cfg["split"]["ratios"]) <= cfg["split"]["size_tol"]).all())
          and bool((abs(tp - tp_all) <= cfg["split"]["tp_share_tol"]).all())
          and bool((langs == df.language.nunique()).all()))
    return {"ok": ok, **{f"{s}_share": share[s] for s in SPLITS}, **{f"{s}_tp": tp[s] for s in SPLITS},
            "min_languages": int(langs.min())}


def time_view(df: pd.DataFrame, test_share: float) -> pd.Series:
    when = pd.to_datetime(df.author_date, utc=True)
    commits = when.groupby(df.hash).first().sort_values(kind="stable")
    test_commits = set(commits.index[int(round(len(commits) * (1 - test_share))):])
    is_test = df.hash.isin(test_commits)
    out = pd.Series(np.where(is_test, "test", "train"), index=df.index, name="split_time")
    out[~is_test & df.group_id.isin(set(df.group_id[is_test]))] = "dropped"
    return out


def counts(df: pd.DataFrame, by: list[str]) -> pd.DataFrame:
    g = df.groupby(by)
    c = pd.DataFrame({"groups": g.group_id.nunique(), "projects": g.repo_url.nunique(), "commits": g.hash.nunique(),
                      "alerts": g.size(), **{lab: g.label.agg(lambda s, lab=lab: int((s == lab).sum()))
                                             for lab in ("TP", "FP", "AMBIGUOUS")}})
    c["TP share"] = c.TP / (c.TP + c.FP)
    return c


def rows(c: pd.DataFrame) -> list[list]:
    return [[*(i if isinstance(i, tuple) else (i,)), *(f"{int(v):,}" for v in r.iloc[:-1]), pct(r.iloc[-1])]
            for i, r in c.iterrows()]


def write_report(df: pd.DataFrame, seed_log: pd.DataFrame, seed: int, cfg: dict, out: Path) -> None:
    head = ["groups", "projects", "commits", "alerts", "TP", "FP", "AMBIGUOUS", "TP share"]
    per = counts(df, ["split"]).reindex(SPLITS)
    tot = counts(df.assign(split="all"), ["split"])
    lang = counts(df, ["language", "split"])
    tcount = counts(df[df.split_time != "dropped"], ["split_time"]).reindex(["train", "test"])
    dropped = df[df.split_time == "dropped"]
    gsize = df.groupby("group_id").size().sort_values(ascending=False)
    top = df.groupby("group_id").repo_url.agg(lambda s: s.value_counts().index[0])
    repos_per_group = df.groupby("group_id").repo_url.nunique()
    cve = df.assign(cve=cves(df)).explode("cve")
    cve = cve[cve.cve != ""]
    cross = cve.groupby("cve").repo_url.nunique()
    cross = cross[cross > 1].index
    cross_one_group = bool((cve[cve.cve.isin(cross)].groupby("cve").group_id.nunique() == 1).all())
    tp_all = (df.label == "TP").sum() / df.label.isin(["TP", "FP"]).sum()
    slog = [[int(r.seed), "yes" if r.ok else "no", pct(r.train_share), pct(r.val_share), pct(r.test_share),
             pct(r.train_tp), pct(r.val_tp), pct(r.test_tp), int(r.min_languages)] for r in seed_log.itertuples()]
    s = cfg["split"]
    md = f"""# Split report

Generated by `data/split.py`; do not edit by hand.

## 1. Groups

A group is a connected component of alerts that share a repository URL, a fork URL from `repo_urls_all`
(compared in lower case), a CVE id, a commit hash or a pre-fix `code_hash`. Splits are made on groups.

- Alerts: {len(df):,}; groups: {df.group_id.nunique():,}; projects: {df.repo_url.nunique():,}; commits: {df.hash.nunique():,}
- Groups holding more than one repository: {int((repos_per_group > 1).sum()):,} (the largest joins {int(repos_per_group.max()):,} repositories)
- CVE ids that appear in more than one repository: {len(cross):,}; {"all of them lie inside a single group" if cross_one_group else "NOT all inside a single group"}
- Largest groups by alerts: {", ".join(f"{top[g]} ({n:,}, {n / len(df):.1%})" for g, n in gsize.head(5).items())}

## 2. Project split (`split`)

Target {" / ".join(f"{r:.0%}" for r in s["ratios"])} by TP+FP alert count. Groups are taken in a seeded random
order and each one goes to the split that is furthest below its target size. A seed is accepted when every split is
within {s["size_tol"] * 100:.0f} points of its target size and of the overall TP share ({pct(tp_all)}), and every
language appears in every split. Seeds are tried in order from `split.seed` and judged by these counts only.
Chosen seed: **{seed}**.

{table(["split", *head], rows(per) + rows(tot))}

AMBIGUOUS alerts get the split of their group but are left out of every TP share and every input file.

### Per language

{table(["language", "split", *head], rows(lang))}

### Seed log

{table(["seed", "accepted", "train size", "val size", "test size", "train TP", "val TP", "test TP", "min languages"], slog)}

## 3. Time view (`split_time`)

The newest {s["time_test_share"]:.0%} of commits by `author_date` form the time test set. Older commits form the
time train set. An older alert whose group also has a commit in the time test set is marked `dropped`.

{table(["split_time", *head], rows(tcount))}

Dropped from time train: {len(dropped):,} alerts ({len(dropped) / len(df):.1%} of all), {dropped.hash.nunique():,} commits,
{dropped.group_id.nunique():,} groups, {int((dropped.label == "TP").sum()):,} TP. Listed in `data/processed/split_time_dropped.csv`.

## 4. Leakage checks

Keys found in more than one split (group, repository, fork URL, CVE, commit hash, code_hash):
project split {len(leaks(df))}, time view {len(leaks(df, "split_time"))}. The same checks run as tests in `tests/test_split.py`.
"""
    out.write_text(md, encoding="utf-8", newline="\n")


def main(argv=None, interim: Path | None = None, processed: Path | None = None, docs: Path | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--seed", type=int, default=None, help="use this seed instead of searching")
    args = ap.parse_args(argv)
    cfg = utils.load_config()
    s = cfg["split"]
    interim = interim or utils.data_dir("interim", cfg)
    processed = processed or utils.data_dir("processed", cfg)
    docs = docs or utils.docs_dir(PHASE)

    df = load(interim)
    df["group_id"] = group_ids(df)
    log(f"{len(df):,} alerts in {df.group_id.nunique():,} groups")

    candidates = [args.seed] if args.seed is not None else list(range(s["seed"], s["seed"] + s["seed_tries"]))
    tried, seed = [], None
    for c in candidates:
        res = {"seed": c, **seed_check(df, assign(df, s["ratios"], c), cfg)}
        tried.append(res)
        log(f"seed {c}: {'ok' if res['ok'] else 'miss'} "
            + " ".join(f"{k}={v:.3f}" for k, v in res.items() if isinstance(v, float)))
        if res["ok"]:
            seed = c
            break
    if seed is None:
        raise SystemExit(f"no seed in {candidates} met the size, TP share and language checks")
    df["split"] = assign(df, s["ratios"], seed)
    df["split_time"] = time_view(df, s["time_test_share"])
    assert leaks(df).empty and leaks(df, "split_time").empty, "leak across splits"

    df[["alert_id", "group_id", "split", "split_time"]].to_parquet(processed / "split_v1.parquet", index=False)
    dropped = df[df.split_time == "dropped"].assign(reason="group also in time test set")
    dropped[["alert_id", "group_id", "hash", "repo_url", "label", "reason"]].to_csv(
        processed / "split_time_dropped.csv", index=False)
    assert (df.split_time != "dropped").sum() + len(dropped) == len(df)
    write_report(df, pd.DataFrame(tried), seed, cfg, docs / "split_report.md")
    log(f"seed {seed}; wrote {processed / 'split_v1.parquet'} and {docs / 'split_report.md'}")


if __name__ == "__main__":
    main()
