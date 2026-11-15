from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import shutil
import sqlite3
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import Any

import requests
from tqdm import tqdm

ML_ROOT = Path(__file__).resolve().parents[1]
if str(ML_ROOT) not in sys.path:
    sys.path.insert(0, str(ML_ROOT))

import utils

STAGE = "[acquire]"
EXPECTED_TABLES = [
    "cve", "fixes", "commits", "file_change", "method_change",
    "cwe_classification", "repository", "cwe",
]


def log(msg: str) -> None:
    print(f"{STAGE} {msg}", flush=True)


def check_free_disk(path: Path, min_free_gb: float) -> float:
    free_gb = shutil.disk_usage(path).free / 1e9
    log(f"free disk on {path.anchor or path}: {free_gb:.1f} GB (need >= {min_free_gb} GB)")
    if free_gb < min_free_gb:
        raise SystemExit(f"{STAGE} not enough free disk: {free_gb:.1f} GB < {min_free_gb} GB")
    return free_gb


def zenodo_file_url(record_id: int, filename: str) -> tuple[str, int, str]:
    api = f"https://zenodo.org/api/records/{record_id}"
    r = requests.get(api, timeout=60)
    r.raise_for_status()
    for f in r.json()["files"]:
        if f["key"] == filename:
            md5 = f["checksum"].split(":", 1)[1]
            return f["links"]["self"], int(f["size"]), md5
    raise SystemExit(f"{STAGE} {filename} not found in Zenodo record {record_id}")


def download_resumable(url: str, dest: Path, total_size: int) -> None:
    have = dest.stat().st_size if dest.exists() else 0
    if have >= total_size:
        log(f"{dest.name} already complete ({have/1e9:.2f} GB)")
        return
    headers = {"Range": f"bytes={have}-"} if have else {}
    with requests.get(url, headers=headers, stream=True, timeout=120) as r:
        r.raise_for_status()
        mode = "ab" if have else "wb"
        with dest.open(mode) as fh, tqdm(total=total_size, initial=have, unit="B",
                                         unit_scale=True, desc=dest.name) as bar:
            for chunk in r.iter_content(chunk_size=8 * 1024 * 1024):
                fh.write(chunk)
                bar.update(len(chunk))


def md5_of_file(path: Path) -> str:
    h = hashlib.md5()
    with path.open("rb") as fh, tqdm(total=path.stat().st_size, unit="B", unit_scale=True,
                                     desc=f"md5 {path.name}") as bar:
        for chunk in iter(lambda: fh.read(16 * 1024 * 1024), b""):
            h.update(chunk)
            bar.update(len(chunk))
    return h.hexdigest()


def find_sql_dump(release_dir: Path) -> Path:
    data_dir = release_dir / "Data"
    for pattern in ("*.sql", "*.sql.gz"):
        hits = sorted(data_dir.glob(pattern))
        if hits:
            return hits[0]
    raise SystemExit(f"{STAGE} no .sql or .sql.gz found under {data_dir}")


def import_with_cli(sql_path: Path, db_path: Path) -> None:
    script = (
        "PRAGMA journal_mode=OFF;\n"
        "PRAGMA synchronous=OFF;\n"
        "PRAGMA cache_size=-2000000;\n"
        f".read {sql_path.as_posix()}\n"
    )
    log(f"importing with sqlite3 CLI -> {db_path}")
    subprocess.run(["sqlite3", str(db_path)], input=script, text=True, check=True,
                   encoding="utf-8")


def import_with_python(sql_path: Path, db_path: Path) -> None:
    log(f"importing with Python sqlite3 module (slow path) -> {db_path}")
    opener = gzip.open if sql_path.suffix == ".gz" else open
    con = sqlite3.connect(db_path)
    con.execute("PRAGMA journal_mode=OFF")
    con.execute("PRAGMA synchronous=OFF")
    buf: list[str] = []
    n = 0
    with opener(sql_path, "rt", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            buf.append(line)
            if sqlite3.complete_statement("".join(buf)):
                con.executescript("".join(buf))
                buf.clear()
                n += 1
                if n % 10000 == 0:
                    log(f"  {n} statements")
    if buf:
        con.executescript("".join(buf))
    con.commit()
    con.close()
    log(f"  {n} statements done")


def table_counts(db_path: Path) -> dict[str, int]:
    con = sqlite3.connect(db_path)
    names = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
    counts = {t: con.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0] for t in names}
    con.close()
    return counts


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-download", action="store_true", help="do not touch the network")
    ap.add_argument("--source-dir", type=Path, default=None,
                    help="already-extracted release folder (contains Data/). Relative to src/ml if not absolute")
    ap.add_argument("--force-python-import", action="store_true", help="ignore sqlite3 CLI even if present")
    ap.add_argument("--config", type=Path, default=None)
    args = ap.parse_args(argv)

    cfg = utils.load_config(args.config)
    dcfg = cfg["data"]
    raw = utils.data_dir("raw", cfg)
    interim = utils.data_dir("interim", cfg)
    db_path = ML_ROOT / cfg["paths"]["db_file"]
    manifest: dict[str, Any] = {
        "stage": "acquire", "started": time.strftime("%Y-%m-%d %H:%M:%S"),
        "cvefixes_version": dcfg["cvefixes"], "zenodo_record": dcfg["zenodo_record"],
        "expected_md5": dcfg["zip_md5"], "md5_status": "not verified",
    }

    if not db_path.exists():
        free_gb = check_free_disk(raw, float(dcfg["min_free_disk_gb"]))
        manifest["free_disk_gb_before"] = round(free_gb, 1)

    source_dir = args.source_dir
    if source_dir is None and dcfg.get("local_extracted_dir"):
        source_dir = Path(dcfg["local_extracted_dir"])
    if source_dir is not None and not source_dir.is_absolute():
        source_dir = (ML_ROOT / source_dir).resolve()

    if source_dir is not None and (source_dir / "Data").exists():
        log(f"using already-extracted release at {source_dir}")
        release_dir = source_dir
        zip_path = next(iter(sorted(raw.glob("*.zip"))), None)
        manifest["source"] = "local extracted folder"
    else:
        zip_path = raw / dcfg["zip_name"]
        if not args.skip_download:
            url, size, md5_api = zenodo_file_url(int(dcfg["zenodo_record"]), dcfg["zip_name"])
            log(f"Zenodo says: {url} size={size/1e9:.2f} GB md5={md5_api}")
            if md5_api != dcfg["zip_md5"]:
                raise SystemExit(f"{STAGE} md5 in config ({dcfg['zip_md5']}) != Zenodo ({md5_api}); fix config first")
            download_resumable(url, zip_path, size)
        if not zip_path.exists():
            raise SystemExit(f"{STAGE} {zip_path} missing and --skip-download given. Manual steps:\n"
                             f"  1. download https://zenodo.org/records/{dcfg['zenodo_record']} -> {zip_path}\n"
                             f"  2. re-run this script with --skip-download")
        release_dir = raw / zip_path.stem
        manifest["source"] = "zenodo download"

    if zip_path is not None and zip_path.exists():
        got = md5_of_file(zip_path)
        manifest["zip_md5"] = got
        manifest["md5_status"] = "OK" if got == dcfg["zip_md5"] else "MISMATCH"
        log(f"md5 {got} -> {manifest['md5_status']}")
        if manifest["md5_status"] != "OK":
            raise SystemExit(f"{STAGE} md5 mismatch, refusing to continue")
        if not (release_dir / "Data").exists():
            log(f"unzipping to {raw}")
            with zipfile.ZipFile(zip_path) as zf:
                zf.extractall(raw)
    else:
        log("WARNING: no zip file, so the archive md5 was NOT checked. "
            "Only the row counts vs the release notes check integrity.")

    manifest["release_dir"] = str(release_dir)
    manifest["release_contents"] = sorted(str(p.relative_to(release_dir)) for p in release_dir.rglob("*")
                                          if p.is_file() and "json" not in p.parts)

    sql_path = find_sql_dump(release_dir)
    manifest["sql_dump"] = str(sql_path)
    manifest["sql_dump_gb"] = round(sql_path.stat().st_size / 1e9, 2)
    if db_path.exists():
        log(f"{db_path} already exists ({db_path.stat().st_size/1e9:.1f} GB), skipping import")
        manifest["import"] = "skipped (db exists)"
    else:
        t0 = time.time()
        use_cli = shutil.which("sqlite3") is not None and not args.force_python_import
        if use_cli and sql_path.suffix == ".gz":
            plain = sql_path.with_suffix("")
            if not plain.exists():
                log(f"gunzip {sql_path.name} -> {plain.name}")
                with gzip.open(sql_path, "rb") as src, plain.open("wb") as dst:
                    shutil.copyfileobj(src, dst, 64 * 1024 * 1024)
            sql_path = plain
        tmp = db_path.with_suffix(".db.partial")
        if tmp.exists():
            tmp.unlink()
        try:
            (import_with_cli if use_cli else import_with_python)(sql_path, tmp)
        except Exception:
            if tmp.exists():
                tmp.unlink()
            raise
        tmp.rename(db_path)
        manifest["import"] = "sqlite3 CLI" if use_cli else "python sqlite3 module"
        manifest["import_seconds"] = round(time.time() - t0)
        log(f"import done in {manifest['import_seconds']} s")

    counts = table_counts(db_path)
    manifest["table_counts"] = counts
    manifest["db_gb"] = round(db_path.stat().st_size / 1e9, 2)
    missing = [t for t in EXPECTED_TABLES if t not in counts]
    log("tables: " + ", ".join(f"{t}={n}" for t, n in counts.items()))
    if missing:
        log(f"CHECK FAILED: missing tables {missing}")
        manifest["check"] = f"FAILED: missing {missing}"
    else:
        fc = counts["file_change"]
        approx = int(dcfg["expected_file_change_rows_approx"])
        ok = 0.5 * approx <= fc <= 2 * approx
        manifest["check"] = "OK" if ok else f"FAILED: file_change={fc} vs ~{approx}"
        log(f"CHECK file_change rows {fc} vs release notes ~{approx}: {'OK' if ok else 'FAILED'}")

    manifest["finished"] = time.strftime("%Y-%m-%d %H:%M:%S")
    out = interim / "download_manifest.json"
    out.write_text(json.dumps(manifest, indent=2), encoding="utf-8", newline="\n")
    log(f"manifest -> {out}")


if __name__ == "__main__":
    main()
