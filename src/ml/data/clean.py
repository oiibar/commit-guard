from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
import zlib
from pathlib import Path
from typing import Any

import duckdb
import numpy as np
import pandas as pd
from datasketch import MinHash, MinHashLSH

ML_ROOT = Path(__file__).resolve().parents[1]
if str(ML_ROOT) not in sys.path:
    sys.path.insert(0, str(ML_ROOT))

import utils
from scope_filters import counts_row, language_table

STAGE = "[preprocess/clean]"
_WS = re.compile(r"\s+")
_TOKEN = re.compile(r"\w+")


def log(msg: str) -> None:
    print(f"{STAGE} {msg}", flush=True)


def normalise_code(text: str) -> str:
    return _WS.sub(" ", text).strip()


def code_hash(text: str) -> str:
    return hashlib.sha1(normalise_code(text).encode("utf-8", errors="surrogatepass")).hexdigest()


def token_ids(text: str) -> np.ndarray:
    toks = {zlib.crc32(t.encode("utf-8", errors="surrogatepass")) for t in _TOKEN.findall(text)}
    return np.fromiter(sorted(toks), dtype=np.uint32, count=len(toks))


def jaccard(a: np.ndarray, b: np.ndarray) -> float:
    if len(a) == 0 and len(b) == 0:
        return 0.0
    inter = len(np.intersect1d(a, b, assume_unique=True))
    return inter / (len(a) + len(b) - inter)


def minhash_of(ids: np.ndarray, num_perm: int) -> MinHash:
    m = MinHash(num_perm=num_perm)
    for v in ids:
        m.update(int(v).to_bytes(4, "little"))
    return m


def is_binary(text: str) -> bool:
    if "\x00" in text:
        return True
    sample = text[:4096]
    if not sample:
        return False
    ctrl = sum(1 for ch in sample if ord(ch) < 32 and ch not in "\t\n\r")
    return ctrl / len(sample) > 0.05


def utf8_ok(text: str) -> bool:
    try:
        text.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


class DropLog:
    def __init__(self, df: pd.DataFrame) -> None:
        self.df = df
        self.dropped: list[pd.DataFrame] = []
        self.waterfall: list[dict[str, Any]] = []

    def drop(self, ids: pd.Index | list[int] | np.ndarray, stage: str, reason: str) -> None:
        ids = pd.Index(ids).unique()
        gone = self.df.loc[self.df["file_change_id"].isin(ids), ["file_change_id"]]
        self.dropped.append(gone.assign(stage=stage, reason=reason))
        self.df = self.df.loc[~self.df["file_change_id"].isin(ids)]
        self.waterfall.append(counts_row(self.df, stage, reason))
        log(f"{stage:<16} dropped {len(gone):>6} -> files={len(self.df)}")

    def dropped_df(self) -> pd.DataFrame:
        if not self.dropped:
            return pd.DataFrame(columns=["file_change_id", "stage", "reason"])
        return pd.concat(self.dropped, ignore_index=True)


def g1_exact_duplicates(dl: DropLog) -> None:
    d = dl.df.sort_values("file_change_id")
    dup = d[d.duplicated(["repo_url", "hash", "filename"], keep="first")]
    dl.drop(dup["file_change_id"], "G1_exact_dup", "duplicate (repo_url, hash, filename)")


def g2_forks(dl: DropLog, stars: dict[str, float]) -> int:
    multi = dl.df["n_repos_for_hash"] > 1
    changed = 0
    if multi.any():
        def pick(urls: str) -> str:
            cands = sorted(set(urls.split(";")))
            return max(cands, key=lambda u: (stars.get(u, -1.0), -cands.index(u)))
        new_url = dl.df.loc[multi, "repo_urls_all"].map(pick)
        changed = int((new_url != dl.df.loc[multi, "repo_url"]).sum())
        dl.df = dl.df.copy()
        dl.df.loc[multi, "repo_url"] = new_url
    d = dl.df.sort_values("file_change_id")
    dup = d[d.duplicated(["hash", "filename"], keep="first")]
    dl.drop(dup["file_change_id"], "G2_fork_dup", "same hash+filename via another fork")
    return changed


def g3_near_duplicates(dl: DropLog, hashes: pd.Series, tokens: dict[int, np.ndarray],
                       ccfg: dict[str, Any], rng: np.random.Generator
                       ) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    thr = float(ccfg["jaccard_threshold"])
    num_perm = int(ccfg["minhash_num_perm"])
    brute_max = int(ccfg.get("bruteforce_max_group", 300))
    n_random = int(ccfg.get("random_pairs_for_histogram", 20000))

    d = dl.df.assign(code_hash=dl.df["file_change_id"].map(hashes)).sort_values("file_change_id")
    if d["code_hash"].isna().any():
        raise RuntimeError(f"G3a: {int(d['code_hash'].isna().sum())} rows have no code_hash, id type mismatch?")
    dup = d[d.duplicated(["programming_language", "code_hash"], keep="first")]
    dl.drop(dup["file_change_id"], "G3a_same_hash", "identical whitespace-normalised code_before")

    pair_rows: list[tuple[int, int, str, float, str]] = []
    cluster_rows: list[tuple[int, int, str]] = []
    stats: dict[str, Any] = {"lsh_languages": [], "bruteforce_languages": [], "candidate_pairs": 0}
    to_drop: list[int] = []
    cluster_id = 0
    for lang, grp in dl.df.groupby("programming_language"):
        ids = grp["file_change_id"].to_numpy()
        n = len(ids)
        if n < 2:
            continue
        cands: set[tuple[int, int]] = set()
        if n <= brute_max:
            stats["bruteforce_languages"].append(lang)
            for i in range(n):
                for j in range(i + 1, n):
                    cands.add((int(ids[i]), int(ids[j])))
        else:
            stats["lsh_languages"].append(lang)
            lsh = MinHashLSH(threshold=max(0.5, thr - 0.1), num_perm=num_perm)
            mhs = {int(i): minhash_of(tokens[int(i)], num_perm) for i in ids}
            for i, m in mhs.items():
                lsh.insert(str(i), m)
            for i, m in mhs.items():
                for j in lsh.query(m):
                    j = int(j)
                    if j != i:
                        cands.add((min(i, j), max(i, j)))
        stats["candidate_pairs"] += len(cands)
        parent: dict[int, int] = {}

        def find(x: int) -> int:
            while parent.get(x, x) != x:
                parent[x] = parent.get(parent[x], parent[x])
                x = parent[x]
            return x

        for a, b in sorted(cands):
            jv = jaccard(tokens[a], tokens[b])
            pair_rows.append((a, b, lang, jv, "candidate"))
            if jv > thr:
                ra, rb = find(a), find(b)
                if ra != rb:
                    parent[max(ra, rb)] = min(ra, rb)
        members: dict[int, list[int]] = {}
        for x in set(parent) | set(parent.values()):
            members.setdefault(find(x), []).append(x)
        for root, mem in members.items():
            if len(mem) < 2:
                continue
            cluster_id += 1
            keep = min(mem)
            for m in mem:
                cluster_rows.append((m, cluster_id, lang))
                if m != keep:
                    to_drop.append(m)
        k = min(n_random, n * (n - 1) // 2)
        if k > 0:
            ia = rng.integers(0, n, size=k)
            ib = rng.integers(0, n, size=k)
            for x, y in zip(ia, ib):
                if x != y:
                    a, b = int(ids[x]), int(ids[y])
                    pair_rows.append((a, b, lang, jaccard(tokens[a], tokens[b]), "random"))
        log(f"  {lang:<12} n={n:>6} candidates={len(cands):>7} clusters={len([m for m in members.values() if len(m) > 1]):>5}")

    dl.drop(to_drop, "G3b_jaccard", f"token-set Jaccard > {thr} within language (lowest id kept)")
    pairs = pd.DataFrame(pair_rows, columns=["id_a", "id_b", "language", "jaccard", "source"])
    clusters = pd.DataFrame(cluster_rows, columns=["file_change_id", "cluster_id", "language"])
    stats["near_dup_clusters"] = int(cluster_id)
    return pairs, clusters, stats


def g4_broken(dl: DropLog, flags: pd.DataFrame) -> None:
    fl = flags.set_index("file_change_id")
    missing = set(dl.df["file_change_id"]) - set(fl.index)
    if missing:
        raise RuntimeError(f"G4: {len(missing)} rows have no sanity flags, id type mismatch? e.g. {sorted(missing)[:3]}")

    def where(col: str, value: bool) -> np.ndarray:
        ids = dl.df["file_change_id"].to_numpy()
        return ids[fl.loc[ids, col].astype(bool).to_numpy() == value]

    dl.drop(where("has_empty_diff", True), "G4_no_diff", "missing diff")
    dl.drop(where("binary", True), "G4_binary", "code_before looks binary")
    dl.drop(where("utf8_ok", False), "G4_not_utf8", "code_before not representable as UTF-8")


def scan_text(parquet: Path, ids: np.ndarray, chunk: int = 400
              ) -> tuple[pd.Series, dict[int, np.ndarray], pd.DataFrame]:
    con = duckdb.connect()
    con.register("want", pd.DataFrame({"file_change_id": ids}))
    cur = con.execute(f"""SELECT b.file_change_id, b.code_before, b.has_empty_diff
                          FROM read_parquet('{parquet.as_posix()}') b JOIN want USING (file_change_id)""")
    hashes: dict[int, str] = {}
    tokens: dict[int, np.ndarray] = {}
    flags: list[tuple[int, bool, bool, bool]] = []
    done = 0
    while True:
        rows = cur.fetchmany(chunk)
        if not rows:
            break
        for fid, code, empty_diff in rows:
            fid = int(fid)
            code = "" if code is None else str(code)
            try:
                hashes[fid] = code_hash(code)
                tokens[fid] = token_ids(code)
                flags.append((fid, bool(empty_diff), is_binary(code), utf8_ok(code)))
            except Exception as exc:
                log(f"  row {fid}: {type(exc).__name__}: {exc} -> marked not utf8")
                hashes[fid] = hashlib.sha1(repr(exc).encode()).hexdigest()
                tokens[fid] = np.zeros(0, dtype=np.uint32)
                flags.append((fid, bool(empty_diff), False, False))
        done += len(rows)
        if done % 4000 == 0:
            log(f"  scanned {done}/{len(ids)}")
    con.close()
    return (pd.Series(hashes, name="code_hash"), tokens,
            pd.DataFrame(flags, columns=["file_change_id", "has_empty_diff", "binary", "utf8_ok"]))


def repo_stars(db_path: Path) -> dict[str, float]:
    import sqlite3
    con = sqlite3.connect(db_path)
    cols = [c[1] for c in con.execute("PRAGMA table_info(repository)")]
    if "stars_count" not in cols:
        con.close()
        log("WARNING repository.stars_count missing, fork rule falls back to alphabetical")
        return {}
    out = {}
    for url, s in con.execute("SELECT repo_url, stars_count FROM repository"):
        try:
            out[url] = float(s)
        except (TypeError, ValueError):
            out[url] = -1.0
    con.close()
    return out


def write_data_scope(cfg: dict[str, Any], waterfall: pd.DataFrame, before_after: pd.DataFrame,
                     lang_counts: pd.DataFrame, stats: dict[str, Any], out: Path) -> None:
    f, c, d = cfg["filters"], cfg["cleaning"], cfg["data"]
    fin = before_after.iloc[-1]
    lines = [
        "# Data scope (Phase 2)", "",
        "Generated by `src/ml/data/clean.py` from `data/interim/*.csv` and the config. Do not edit by hand.", "",
        f"Dataset: CVEfixes {d['cvefixes']} (Zenodo record {d['zenodo_record']}, md5 of zip `{d['zip_md5']}`), "
        f"dataset version `{d['dataset_version']}`.", "",
        "## Chosen languages", "",
        (", ".join(f["chosen_languages"]) if f["chosen_languages"] else
         "**None set.** All Semgrep-supported languages are kept."), "",
        "## Filters and cleaning, in order", "",
        "| stage | commits | files | projects | what |", "|---|---|---|---|---|",
    ]
    for _, r in waterfall.iterrows():
        lines.append(f"| {r['stage']} | {r['commits']} | {r['files']} | {r['projects']} | {r['note']} |")
    lines += ["", "## Why these filters", "",
              f"- `MODIFY` only: ADD/DELETE/RENAME have no vulnerable 'before' version to scan.",
              f"- Non-empty `code_before`: Semgrep scans the pre-fix file.",
              f"- Semgrep languages: {', '.join(f['semgrep_languages'])}.",
              f"- File <= {f['max_file_bytes']} bytes; vendored/minified paths {f['vendored_patterns']} dropped.",
              f"- Commits touching > {f['max_files_per_commit']} files dropped (in mass changes an "
              "'alert on a changed line' label means nothing).",
              f"- Per-project cap {f['project_share_cap']:.0%}: {'APPLIED' if f['apply_project_cap'] else 'flagged only, NOT applied'}.",
              f"- Fork rule: `{c['fork_rule']}` ({stats.get('fork_rows_repointed', 0)} rows re-pointed).",
              f"- Near-duplicates: SHA1 of whitespace-normalised code, then token-set Jaccard > {c['jaccard_threshold']} "
              f"within a language ({stats.get('near_dup_clusters', 0)} clusters; MinHash LSH for "
              f"{len(stats.get('lsh_languages', []))} languages, brute force for {len(stats.get('bruteforce_languages', []))}).",
              "", "## Final counts", "",
              f"**{int(fin['commits'])} commits, {int(fin['files'])} files, {int(fin['projects'])} projects**", "",
              "| language | files | commits | projects |", "|---|---|---|---|"]
    for lang, r in lang_counts.iterrows():
        lines.append(f"| {lang} | {r['files']} | {r['commits']} | {r['projects']} |")
    lines += ["", "## License and citation", "", f"Data license: {d['license']}.", "", d["citation"], ""]
    out.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    log(f"data_scope -> {out}")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", type=Path, default=None)
    args = ap.parse_args(argv)
    cfg = utils.load_config(args.config)
    ccfg = cfg["cleaning"]
    seed = int(cfg["seeds"][0])
    utils.set_seed(seed)
    rng = np.random.default_rng(seed)
    interim = utils.data_dir("interim", cfg)
    scoped = interim / "files_scoped.parquet"
    if not scoped.exists():
        raise SystemExit(f"{STAGE} {scoped} missing, run scope_filters.py first")
    t0 = time.time()

    con = duckdb.connect()
    meta = con.execute(f"""SELECT file_change_id, hash, repo_url, repo_urls_all, n_repos_for_hash, filename,
                                  programming_language, author_date
                           FROM read_parquet('{scoped.as_posix()}')""").df()
    con.close()
    log(f"loaded {len(meta)} scoped rows")
    dl = DropLog(meta)

    g1_exact_duplicates(dl)
    stars = repo_stars(ML_ROOT / cfg["paths"]["db_file"])
    repointed = g2_forks(dl, stars)

    log("scanning code_before (hash, tokens, sanity flags) ...")
    hashes, tokens, flags = scan_text(scoped, dl.df["file_change_id"].to_numpy())
    pairs, clusters, stats = g3_near_duplicates(dl, hashes, tokens, ccfg, rng)
    stats["fork_rows_repointed"] = repointed
    g4_broken(dl, flags)

    kept = dl.df.assign(code_hash=dl.df["file_change_id"].map(hashes))
    out = interim / "files_clean.parquet"
    con = duckdb.connect()
    con.register("kept", kept[["file_change_id", "repo_url", "code_hash"]])
    con.execute(f"""COPY (SELECT b.* EXCLUDE (repo_url), k.repo_url, k.code_hash
                          FROM read_parquet('{scoped.as_posix()}') b JOIN kept k USING (file_change_id))
                    TO '{out.as_posix()}' (FORMAT PARQUET, COMPRESSION ZSTD)""")
    n_base = con.execute(f"SELECT count(*) FROM read_parquet('{(interim / 'base_table.parquet').as_posix()}')").fetchone()[0]
    con.close()
    log(f"files_clean -> {out}")

    dropped_prev = pd.read_csv(interim / "dropped_log.csv")
    dropped_prev = dropped_prev[~dropped_prev["stage"].str.startswith("G")]
    dropped_all = pd.concat([dropped_prev, dl.dropped_df()], ignore_index=True)
    dropped_all.to_csv(interim / "dropped_log.csv", index=False)

    wf_prev = pd.read_csv(interim / "counts_waterfall.csv")
    wf_prev = wf_prev[~wf_prev["stage"].str.startswith("G")]
    waterfall = pd.concat([wf_prev, pd.DataFrame(dl.waterfall)], ignore_index=True)
    waterfall.to_csv(interim / "counts_waterfall.csv", index=False)

    before_after = pd.DataFrame([
        {"stage": "after_scope_filters", "commits": meta["hash"].nunique(), "files": len(meta), "projects": meta["repo_url"].nunique()},
        {"stage": "after_cleaning", "commits": kept["hash"].nunique(), "files": len(kept), "projects": kept["repo_url"].nunique()},
    ])
    before_after.to_csv(interim / "before_after.csv", index=False)
    pairs.to_csv(interim / "jaccard_pairs.csv", index=False)
    clusters.to_csv(interim / "near_dup_clusters.csv", index=False)
    lang_counts = language_table(kept)
    lang_counts.to_csv(interim / "language_counts_clean.csv")

    total = len(kept) + len(dropped_all)
    stats.update({"rows_base": int(n_base), "rows_clean": int(len(kept)), "rows_dropped_total": int(len(dropped_all)),
                  "dropped_ids_unique": bool(not dropped_all["file_change_id"].duplicated().any()),
                  "seed": seed, "seconds": round(time.time() - t0)})
    (interim / "cleaning_stats.json").write_text(json.dumps(stats, indent=2), encoding="utf-8", newline="\n")
    write_data_scope(cfg, waterfall, before_after, lang_counts, stats, interim / "data_scope.md")

    print("\n" + waterfall.to_string(index=False))
    print("\n" + before_after.to_string(index=False))
    assert stats["dropped_ids_unique"], "a file_change_id appears twice in dropped_log.csv"
    assert total == n_base, f"kept {len(kept)} + dropped {len(dropped_all)} = {total} != base {n_base}"
    log(f"CHECK kept + dropped == original ({n_base}): OK   [{stats['seconds']} s]")


if __name__ == "__main__":
    main()
