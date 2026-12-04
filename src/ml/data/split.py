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


def write_report(df: pd.DataFrame, seed: int, cfg: dict, out: Path) -> None:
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
    size = (per.TP + per.FP) / (per.TP + per.FP).sum()
    low = lang.xs("test", level="split").TP.nsmallest(1)
    s = cfg["split"]
    md = f"""# Split report

Generated by `data/split.py`. Raw numbers: `data/processed/split_v1.parquet`, `split_time_dropped.csv`.

## Key findings

- {len(df):,} alerts form {df.group_id.nunique():,} groups, and every group lies in one split.
- Seed {seed} gives {" / ".join(f"{size[k]:.1%}" for k in SPLITS)} of TP+FP alerts in train / val / test.
- The TP share is {pct(per.loc["train", "TP share"])} in train, {pct(per.loc["val", "TP share"])} in val and {pct(per.loc["test", "TP share"])} in test.
- No group, repository, fork URL, CVE, commit hash or code_hash occurs in two splits (leaks: project split {len(leaks(df))}, time view {len(leaks(df, "split_time"))}).
- The time view drops {len(dropped):,} alerts ({len(dropped) / len(df):.1%}) from its train set.

## Method

- A group is a connected component of alerts that share a repository URL, a fork URL, a CVE id, a commit hash or a pre-fix `code_hash`.
- Groups are taken in seeded random order. Each goes to the split furthest below its target of {" / ".join(f"{r:.0%}" for r in s["ratios"])}.
- A seed is accepted when sizes and TP share are within {s["size_tol"] * 100:.0f} points and every language is in every split.
- AMBIGUOUS alerts follow their group and are left out of TP shares and model inputs.
- Time view: the newest {s["time_test_share"]:.0%} of commits by `author_date` are the test set. Older alerts in a group that also has a test commit are dropped.

## Results

{table(["split", *head], rows(per) + rows(tot))}

{table(["split_time", *head], rows(tcount))}

## Limits

- The largest group is {top[gsize.index[0]]} with {gsize.iloc[0]:,} alerts ({gsize.iloc[0] / len(df):.1%}). {int((repos_per_group > 1).sum())} groups hold more than one repository.
- {len(cross)} CVE ids appear in more than one repository; {"all lie inside a single group" if cross_one_group else "NOT all inside a single group"}.
- The test split has {int(low.iloc[0])} TP for {low.index[0]}, so per-language test results are noisy.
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
    write_report(df, seed, cfg, docs / "split_report.md")
    log(f"seed {seed}; wrote {processed / 'split_v1.parquet'} and {docs / 'split_report.md'}")


if __name__ == "__main__":
    main()
