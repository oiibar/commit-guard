from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path, PurePosixPath

import pandas as pd
import yaml

ML_ROOT = Path(__file__).resolve().parents[1]
if str(ML_ROOT) not in sys.path:
    sys.path.insert(0, str(ML_ROOT))

import utils

STAGE = "[labeling/semgrep_scan]"
LANGS = ["python", "javascript", "typescript", "java", "php"]
RULES_SRC = "semgrep-rules"
SHARD = 500
MAX_BYTES = 1048576  # = cfg data scope max_file_bytes
CFG_PREFIX = "rules."  # check_id prefix for --config /rules (verify against a real result)
ALERT_COLS = ["alert_id", "file_change_id", "rule_id", "path", "start_line", "end_line", "start_col",
              "end_col", "severity", "message", "cwe_rule"]
ERR_COLS = ["file_change_id", "path", "error_type", "level", "message", "timeout_s", "resolved_on_retry"]
CWE = re.compile(r"CWE-(\d+)", re.I)
ILLEGAL = re.compile(r'[<>:"|?*\\\x00-\x1f]')


def log(msg: str) -> None:
    print(f"{STAGE} {msg}", flush=True)


# ---------- pure helpers (unit-tested) ----------
def split_result_path(p: str) -> tuple[int, str]:
    parts = PurePosixPath(p.replace("\\", "/")).parts
    if parts and parts[0] == ".":
        parts = parts[1:]
    return int(parts[0]), "/".join(parts[1:])  # first component is the folder; never count from the end


def cwe_ids(meta_cwe) -> str:
    items = [meta_cwe] if isinstance(meta_cwe, str) else (meta_cwe or [])
    out: list[str] = []
    for s in items:
        for n in CWE.findall(str(s)):
            if f"CWE-{n}" not in out:
                out.append(f"CWE-{n}")
    return ";".join(out)


def strip_rule_prefix(check_id: str) -> str:
    rid = check_id[len(CFG_PREFIX):] if check_id.startswith(CFG_PREFIX) else check_id
    assert rid.split(".")[0] in LANGS, f"unexpected check_id {check_id!r}"
    return rid


def keep_security(doc) -> dict | None:
    """Rule file doc with only security rules, or None (fixture / no rules:)."""
    if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list):
        return None
    keep = [r for r in doc["rules"] if isinstance(r, dict) and (r.get("metadata") or {}).get("category") == "security"]
    return {**doc, "rules": keep} if keep else None


# ---------- paths / docker ----------
def lp(p: Path) -> str:
    """Windows extended-length path (57 files exceed MAX_PATH)."""
    a = os.path.abspath(p)
    return "\\\\?\\" + a if os.name == "nt" else a


CT = "cg-semgrep"


def docker(*a: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *a], capture_output=True, text=True, encoding="utf-8", errors="replace",
                          check=check)


def container_ready() -> bool:
    r = docker("exec", CT, "test", "-f", "/scan/.semgrepignore", check=False)
    return r.returncode == 0


def stage(cfg: dict) -> None:
    """Long-lived container with scan tree + rules on the container FS (bind-mount walk is ~5 min/run)."""
    interim = utils.data_dir("interim", cfg)
    out = interim / "semgrep_raw"
    out.mkdir(exist_ok=True)
    docker("rm", "-f", CT, check=False)
    docker("run", "-d", "--name", CT, "-v", f"{out}:/out", "-w", "/scan", "--entrypoint", "sleep",
           f"semgrep/semgrep:{cfg['semgrep']['version']}", "infinity")
    t0 = time.time()
    docker("cp", f"{interim / 'scan'}/.", f"{CT}:/scan")
    docker("cp", f"{interim / 'semgrep_rules'}/.", f"{CT}:/rules")
    n = int(docker("exec", CT, "sh", "-c", "find /scan -type f | wc -l").stdout)
    log(f"staged {n} files in {time.time() - t0:.0f}s")
    assert n == len(folder_list(cfg)) + 1, f"{n} files in container"


def run_semgrep(cfg: dict, folders: list[str], out: Path, timeout: int) -> tuple[int, str]:
    """Run one scan in the container; `out` (host path) is only created on success (temp name then rename)."""
    tmp = out.with_name(out.name + ".tmp")
    tmp.unlink(missing_ok=True)
    r = docker("exec", "-w", "/scan", CT, "semgrep", "scan", "--config", "/rules", "--json", "--metrics=off",
               "--verbose", "--disable-version-check", "--no-git-ignore", "--project-root", ".", "--timeout", str(timeout),
               "--max-target-bytes", str(MAX_BYTES), "--x-parmap", "--jobs", "2", "--output", f"/out/{tmp.name}", *folders,
               check=False)
    ok = r.returncode == 0 and tmp.exists()
    if ok:
        os.replace(tmp, out)
    return r.returncode, r.stderr[-2000:] + ("" if ok else " FAILED")


# ---------- rules ----------
def cmd_rules(cfg: dict, args) -> None:
    src = utils.data_dir("raw", cfg) / RULES_SRC
    dst = utils.data_dir("interim", cfg) / "semgrep_rules"
    sha = subprocess.run(["git", "-C", str(src), "rev-parse", "HEAD"], capture_output=True, text=True,
                         check=True).stdout.strip()
    want = cfg["semgrep"]["rules_commit"]
    assert want == "<git sha>" or sha == want, f"rules clone {sha} != config {want}"
    log(f"rules sha {sha}")
    shutil.rmtree(dst, ignore_errors=True)
    counts: dict[str, dict[str, int]] = {}
    for lang in LANGS:
        c = counts[lang] = {"files": 0, "rules": 0}
        for f in sorted(p for p in (src / lang).rglob("*") if p.suffix in {".yaml", ".yml"}):
            if f.name.endswith((".test.yaml", ".test.yml")):
                continue
            doc = keep_security(yaml.safe_load(f.read_text(encoding="utf-8")))
            if doc is None:
                continue
            out = dst / f.relative_to(src)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=10**6),
                           encoding="utf-8", newline="\n")
            c["files"] += 1
            c["rules"] += len(doc["rules"])
        log(f"{lang}: {c['files']} files, {c['rules']} security rules")
    manifest = {"sha": sha, "version": cfg["semgrep"]["version"], "folders": counts,
                "total_rules": sum(c["rules"] for c in counts.values())}
    (dst.parent / "semgrep_rules_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    # validate refuses to run without a /src code volume, so mount the data dir there
    r = subprocess.run(["docker", "run", "--rm", "-v", f"{utils.ML_ROOT / 'data'}:/src", "-w", "/src",
                        f"semgrep/semgrep:{cfg['semgrep']['version']}", "semgrep", "--validate", "--config",
                        "interim/semgrep_rules", "--metrics=off", "--disable-version-check"],
                       capture_output=True, text=True)
    log(f"validate rc={r.returncode}: {(r.stdout + r.stderr).strip()[-300:]}")
    assert r.returncode == 0, "semgrep --validate failed"


# ---------- tree ----------
def cmd_tree(cfg: dict, args) -> None:
    interim = utils.data_dir("interim", cfg)
    df = pd.read_parquet(interim / "files_clean.parquet", columns=["file_change_id", "old_path", "code_before"])
    scan = interim / "scan"
    for fcid, op, code in zip(df.file_change_id, df.old_path, df.code_before):  # trust boundary
        assert isinstance(op, str) and op and isinstance(code, str), fcid
        assert not op.startswith("/") and not re.match(r"^[A-Za-z]:", op), op
        assert ".." not in op.split("/") and not ILLEGAL.search(op), op
    assert df.file_change_id.is_unique
    for fcid, op, code in zip(df.file_change_id, df.old_path, df.code_before):
        p = scan / str(fcid) / op
        os.makedirs(lp(p.parent), exist_ok=True)
        with open(lp(p), "w", newline="", encoding="utf-8", errors="surrogatepass") as fh:
            fh.write(code)
    with open(lp(scan / ".semgrepignore"), "w"):
        pass
    n = len([d for d in os.listdir(scan) if d != ".semgrepignore"])
    assert n == len(df), f"{n} folders != {len(df)} rows"
    log(f"wrote {n} folders under {scan}")


# ---------- scan ----------
def folder_list(cfg: dict) -> list[str]:
    scan = utils.data_dir("interim", cfg) / "scan"
    return sorted((d for d in os.listdir(scan) if d != ".semgrepignore"), key=int)


def parses(p: Path) -> bool:
    try:
        json.loads(p.read_text(encoding="utf-8"))
        return True
    except (OSError, ValueError):
        return False


def scan_one(cfg: dict, folders: list[str], name: str, timeout: int) -> None:
    if not container_ready():
        stage(cfg)
    raw = utils.data_dir("interim", cfg) / "semgrep_raw"
    raw.mkdir(exist_ok=True)
    t0 = time.time()
    rc, tail = run_semgrep(cfg, folders, raw / f"{name}.json", timeout)
    (raw / f"{name}.log").write_text(f"exit={rc}\nfolders={len(folders)}\nseconds={time.time() - t0:.0f}\n{tail}\n",
                                     encoding="utf-8")
    log(f"{name}: exit={rc}, {len(folders)} folders, {time.time() - t0:.0f}s")
    assert rc == 0, f"{name} failed, see semgrep_raw/{name}.log"


def cmd_scan(cfg: dict, args) -> None:
    folders = folder_list(cfg)
    if args.limit is not None:
        return scan_one(cfg, folders[:args.limit], "smoke", cfg["semgrep"]["timeout_s"])
    n_shards = -(-len(folders) // SHARD)
    raw = utils.data_dir("interim", cfg) / "semgrep_raw"
    for k in ([args.shard] if args.shard is not None else range(n_shards)):
        if args.resume and parses(raw / f"shard_{k:03d}.json"):
            log(f"shard_{k:03d} exists, skipping")
            continue
        scan_one(cfg, folders[k * SHARD:(k + 1) * SHARD], f"shard_{k:03d}", cfg["semgrep"]["timeout_s"])


# ---------- collect ----------
def load_runs(paths: list[Path]) -> tuple[list[dict], list[dict], set[str], dict[str, str]]:
    results, errors, scanned, skipped = [], [], set(), {}
    for p in paths:
        j = json.loads(p.read_text(encoding="utf-8"))
        results += j["results"]
        errors += j["errors"]
        scanned |= {str(split_result_path(s)[0]) for s in j["paths"]["scanned"]}
        for s in j["paths"].get("skipped", []):
            skipped[str(split_result_path(s["path"])[0])] = s.get("reason", "unknown")
    return results, errors, scanned, skipped


def err_rows(errors: list[dict], ids: dict[int, str], timeout: int) -> list[dict]:
    rows = []
    for e in errors:
        # rule/config errors carry no file path: broken setup, abort
        assert e.get("path"), f"non-file error, broken setup: {e}"
        fcid, rest = split_result_path(e["path"])
        assert fcid in ids and rest == ids[fcid], f"error path not in scan tree: {e['path']}"
        t = e.get("type")
        rows.append({"file_change_id": fcid, "path": rest, "error_type": t[0] if isinstance(t, list) else t,
                     "level": e.get("level"), "message": (e.get("message") or "")[:500], "timeout_s": timeout,
                     "resolved_on_retry": False})
    return rows


def cmd_collect(cfg: dict, args) -> None:
    interim = utils.data_dir("interim", cfg)
    raw = interim / "semgrep_raw"
    files = pd.read_parquet(interim / "files_clean.parquet", columns=["file_change_id", "old_path"])
    ids = dict(zip(files.file_change_id.astype(int), files.old_path))
    t = cfg["semgrep"]["timeout_s"]
    smoke = raw / "smoke.json"
    shards = sorted(raw.glob("shard_*.json")) or ([smoke] if smoke.exists() else [])
    assert shards, "no scan output"
    if shards == [smoke]:  # smoke-only: restrict accounting to the folders actually scanned
        ids = {int(i): ids[int(i)] for i in folder_list(cfg)[:50]}
    else:
        assert len(shards) == -(-len(ids) // SHARD), f"expected all shards, found {len(shards)}"
    res1, err1, scanned, skipped = load_runs(shards)
    rows1 = err_rows(err1, ids, t)
    # PartialParsing = file still scanned with a partial AST (results kept): logged, not counted as failed
    hard = lambda rows: {r["file_change_id"] for r in rows if r["error_type"] != "PartialParsing"}
    bad = sorted(hard(rows1))
    redo = set(bad)
    retry = raw / "retry.json"
    if bad and not retry.exists():
        log(f"retrying {len(bad)} errored files with timeout 120")
        scan_one(cfg, [str(i) for i in bad], "retry", 120)
    rows2: list[dict] = []
    if retry.exists():
        res2, err2, sc2, _ = load_runs([retry])
        rows2 = err_rows(err2, ids, 120)
        res1 = [r for r in res1 if split_result_path(r["path"])[0] not in redo] + res2
        scanned |= sc2
    still = hard(rows2)
    for r in rows1:
        r["resolved_on_retry"] = r["file_change_id"] in redo and r["file_change_id"] not in still
    pd.DataFrame(rows1 + rows2, columns=ERR_COLS).to_csv(interim / "semgrep_errors.csv", index=False)

    alerts = []
    for r in res1:
        fcid, rest = split_result_path(r["path"])
        assert fcid in ids and rest == ids[fcid], f"result path mismatch: {r['path']}"
        ex = r["extra"]
        alerts.append({"file_change_id": fcid, "rule_id": strip_rule_prefix(r["check_id"]), "path": rest,
                       "start_line": r["start"]["line"], "end_line": r["end"]["line"],
                       "start_col": r["start"]["col"], "end_col": r["end"]["col"], "severity": ex.get("severity", ""),
                       "message": ex.get("message", ""), "cwe_rule": cwe_ids((ex.get("metadata") or {}).get("cwe"))})
    df = pd.DataFrame(alerts, columns=ALERT_COLS[1:])
    n0 = len(df)
    df = df.drop_duplicates(["file_change_id", "path", "rule_id", "start_line", "end_line", "start_col", "end_col"])
    log(f"dropped {n0 - len(df)} exact duplicate alerts")
    df = df.sort_values(["file_change_id", "path", "start_line", "end_line", "rule_id"], kind="stable")
    df.insert(0, "alert_id", range(len(df)))
    df = df.astype({c: "int64" for c in ["alert_id", "file_change_id", "start_line", "end_line", "start_col", "end_col"]})
    df.to_parquet(interim / "alerts_raw.parquet", index=False)

    with_alerts = set(df.file_change_id)
    errored = still
    buckets = {"with_alerts": 0, "scanned_no_alerts": 0, "errored": 0, "not_targeted": 0}
    reasons: dict[str, int] = {}
    for i in ids:
        if i in errored:
            buckets["errored"] += 1
        elif i in with_alerts:
            buckets["with_alerts"] += 1
        elif str(i) in scanned:
            buckets["scanned_no_alerts"] += 1
        else:
            buckets["not_targeted"] += 1
            k = skipped.get(str(i), "not_in_paths_scanned")
            reasons[k] = reasons.get(k, 0) + 1
    assert sum(buckets.values()) == len(ids) and (len(ids) == 50 or len(ids) == 11284), buckets
    acc = {**buckets, "total": len(ids), "not_targeted_reasons": reasons, "alerts": len(df),
           "duplicates_dropped": n0 - len(df), "errored_with_alerts": len(errored & with_alerts),
           "partial_parsing_files": len({r["file_change_id"] for r in rows1 if r["error_type"] == "PartialParsing"}),
           "error_rate_before_retry": len(bad) / len(ids), "error_rate_after_retry": len(errored) / len(ids)}
    (interim / "scan_accounting.json").write_text(json.dumps(acc, indent=2) + "\n", encoding="utf-8")
    log(json.dumps(acc))


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description="Semgrep scan of files_clean.code_before (labeling steps 3.1-3.3)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("rules")
    sub.add_parser("tree")
    sub.add_parser("collect")
    sc = sub.add_parser("scan")
    sc.add_argument("--shard", type=int)
    sc.add_argument("--resume", action="store_true")
    sc.add_argument("--limit", type=int)
    args = ap.parse_args(argv)
    cfg = utils.load_config()
    {"rules": cmd_rules, "tree": cmd_tree, "scan": cmd_scan, "collect": cmd_collect}[args.cmd](cfg, args)


if __name__ == "__main__":
    main()
