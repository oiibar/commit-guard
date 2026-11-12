from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

import duckdb
import pandas as pd

ML_ROOT = Path(__file__).resolve().parents[1]
if str(ML_ROOT) not in sys.path:
    sys.path.insert(0, str(ML_ROOT))

import utils

STAGE = "[preprocess/scope]"

META_COLS = ["file_change_id", "hash", "repo_url", "filename", "old_path", "new_path",
             "change_type", "programming_language", "code_bytes", "files_in_commit",
             "has_empty_code_before"]


def log(msg: str) -> None:
    print(f"{STAGE} {msg}", flush=True)


def counts_row(df: pd.DataFrame, stage: str, note: str = "") -> dict[str, Any]:
    return {"stage": stage, "commits": int(df["hash"].nunique()), "files": int(len(df)),
            "projects": int(df["repo_url"].nunique()), "note": note}


def is_vendored(path: pd.Series, patterns: list[str]) -> pd.Series:
    p = path.fillna("").astype(str).str.replace("\\", "/", regex=False).str.lower()
    mask = pd.Series(False, index=path.index)
    for pat in patterns:
        pat = pat.lower()
        if pat.startswith("."):
            mask |= p.str.endswith(pat)
        else:
            mask |= p.str.contains(pat, regex=False)
    return mask


def apply_filters(meta: pd.DataFrame, fcfg: dict[str, Any]) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    df = meta.copy()
    waterfall = [counts_row(df, "F0_raw", "all file_change rows")]
    dropped: list[pd.DataFrame] = []

    def drop(mask: pd.Series, stage: str, reason: str) -> None:
        nonlocal df
        gone = df.loc[mask, ["file_change_id"]].assign(stage=stage, reason=reason)
        dropped.append(gone)
        df = df.loc[~mask]
        waterfall.append(counts_row(df, stage, reason))
        log(f"{stage:<22} dropped {len(gone):>6}  -> files={len(df)}")

    ct = fcfg["change_type"]
    drop(df["change_type"] != ct, "F1_modify", f"change_type != {ct}")

    drop(df["has_empty_code_before"].astype(bool), "F2_code_before", "empty code_before")

    sup = set(fcfg["semgrep_languages"])
    drop(~df["programming_language"].isin(sup), "F3_semgrep_lang", "language not supported by Semgrep")

    chosen = list(fcfg.get("chosen_languages") or [])
    if chosen:
        drop(~df["programming_language"].isin(set(chosen)), "F3b_chosen_lang",
             f"language not in chosen set {chosen}")

    mx = int(fcfg["max_file_bytes"])
    drop(df["code_bytes"] > mx, "F4_size", f"code_before > {mx} bytes")

    pats = list(fcfg["vendored_patterns"])
    vend = is_vendored(df["filename"], pats) | is_vendored(df["old_path"], pats) | is_vendored(df["new_path"], pats)
    drop(vend, "F5_vendored", f"path matches {pats}")

    mf = int(fcfg["max_files_per_commit"])
    drop(df["files_in_commit"] > mf, "F6_files_per_commit", f"commit touches > {mf} files")

    if fcfg.get("apply_project_cap"):
        cap = float(fcfg["project_share_cap"])
        share = df["repo_url"].map(df["repo_url"].value_counts(normalize=True))
        drop(share > cap, "F7_project_cap", f"project share > {cap:.0%}")

    dropped_df = (pd.concat(dropped, ignore_index=True) if dropped
                  else pd.DataFrame(columns=["file_change_id", "stage", "reason"]))
    return df, pd.DataFrame(waterfall), dropped_df


def language_table(df: pd.DataFrame) -> pd.DataFrame:
    g = df.groupby("programming_language")
    out = pd.DataFrame({"files": g.size(), "commits": g["hash"].nunique(), "projects": g["repo_url"].nunique()})
    return out.sort_values("files", ascending=False)


def project_share(df: pd.DataFrame, cap: float) -> pd.DataFrame:
    vc = df["repo_url"].value_counts()
    out = pd.DataFrame({"files": vc, "share": vc / vc.sum()})
    out["above_cap"] = out["share"] > cap
    out["cum_share"] = out["share"].cumsum()
    return out


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", type=Path, default=None)
    args = ap.parse_args(argv)
    cfg = utils.load_config(args.config)
    fcfg = cfg["filters"]
    interim = utils.data_dir("interim", cfg)
    base = interim / "base_table.parquet"
    if not base.exists():
        raise SystemExit(f"{STAGE} {base} missing, run build_base_table.py first")

    con = duckdb.connect()
    meta = con.execute(f"SELECT {', '.join(META_COLS)} FROM read_parquet('{base.as_posix()}')").df()
    log(f"loaded metadata for {len(meta)} rows")

    kept, waterfall, dropped = apply_filters(meta, fcfg)

    assert len(kept) + len(dropped) == len(meta), "kept + dropped != original"
    assert not dropped["file_change_id"].duplicated().any(), "a row was dropped twice"
    log(f"CHECK kept {len(kept)} + dropped {len(dropped)} == {len(meta)}: OK")

    waterfall.to_csv(interim / "counts_waterfall.csv", index=False)
    dropped.to_csv(interim / "dropped_log.csv", index=False)
    lang = language_table(kept)
    lang.to_csv(interim / "language_counts.csv")
    share = project_share(kept, float(fcfg["project_share_cap"]))
    share.to_csv(interim / "project_share.csv")

    con.register("kept_ids", kept[["file_change_id"]])
    out = interim / "files_scoped.parquet"
    con.execute(f"""COPY (SELECT b.* FROM read_parquet('{base.as_posix()}') b
                    JOIN kept_ids k USING (file_change_id))
                    TO '{out.as_posix()}' (FORMAT PARQUET, COMPRESSION ZSTD)""")
    log(f"files_scoped -> {out}")

    print("\n" + waterfall.to_string(index=False))
    print("\nPer-language counts after filters:\n" + lang.to_string())
    cand = [l for l in fcfg["candidate_languages"] if l in lang.index]
    print("\nCandidates:", lang.loc[cand].to_string())
    cc = [l for l in ("C", "C++") if l in lang.index]
    if cc:
        print("\nC/C++ coverage:\n" + lang.loc[cc].to_string())
    above = share[share["above_cap"]]
    print(f"\nProjects above the {fcfg['project_share_cap']:.0%} cap (flagged, NOT applied): {len(above)}")
    if len(above):
        print(above.head(10).to_string())
    if not fcfg.get("chosen_languages"):
        print(f"\n{STAGE} chosen_languages is empty. Pick 2-4 languages, put them in "
              f"configs/main.yaml filters.chosen_languages and re-run this script.")


if __name__ == "__main__":
    main()
