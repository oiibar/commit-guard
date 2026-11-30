import json
import shutil
import subprocess
import tempfile
from pathlib import Path

BACKEND = Path(__file__).resolve().parent
RULES_DIR = BACKEND / "semgrep_rules"  # made by setup_rules.py
TIMEOUT_S = 30  # same as src/ml/configs/main.yaml -> semgrep.timeout_s

# the 5 languages the model was trained on (src/ml/configs/main.yaml -> filters.chosen_languages)
LANGUAGES = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".php": "php",
}
# copied libraries, skipped in training too (filters.vendored_patterns)
VENDORED = [".min.js", "node_modules/", "vendor/", "third_party/"]


def language_of(path):
    return LANGUAGES.get(Path(path).suffix.lower())


def files_to_scan(files):
    # files = list from analyze.changed_files(); keep only files Semgrep should check
    result = []
    for f in files:
        path = f["file"]
        if f["status"] == "removed" or not f["added_lines"]:
            continue  # nothing new in this file
        if language_of(path) is None or any(p in path for p in VENDORED):
            continue
        if path.startswith("/") or ".." in path.split("/"):
            continue  # strange path, do not write it to disk
        result.append(f)
    return result


def clean_path(path):
    path = path.replace("\\", "/")
    return path[2:] if path.startswith("./") else path


def clean_rule_id(check_id):
    # Semgrep puts the rules folder path in front of the rule id:
    # "...semgrep_rules.python.lang.security.audit.eval" -> "python.lang.security.audit.eval"
    parts = check_id.split(".")
    if "semgrep_rules" in parts:
        parts = parts[parts.index("semgrep_rules") + 1:]
    return ".".join(parts)


def alerts_on_added_lines(semgrep_output, files):
    # keep only alerts that touch at least one line added by the commit
    added = {f["file"]: set(f["added_lines"]) for f in files}
    alerts = []
    for r in semgrep_output.get("results", []):
        path = clean_path(r["path"])
        start, end = r["start"]["line"], r["end"]["line"]
        if not any(line in added.get(path, set()) for line in range(start, end + 1)):
            continue
        alerts.append({
            "alert_id": f"a{len(alerts) + 1}",
            "rule_id": clean_rule_id(r["check_id"]),
            "file": path,
            "start_line": start,
            "end_line": end,
            "severity": r["extra"].get("severity", "INFO"),
            "message": r["extra"].get("message", ""),
            "language": language_of(path),
        })
    return alerts


def semgrep_command():
    found = shutil.which("semgrep")
    if found:
        return found
    pipx_path = Path.home() / ".local" / "bin" / "semgrep.exe"  # where pipx puts it on Windows
    if pipx_path.exists():
        return str(pipx_path)
    raise RuntimeError("semgrep not found, install it: python -m pipx install semgrep==1.183.0")


def run_semgrep(folder):
    if not RULES_DIR.exists():
        raise RuntimeError("no Semgrep rules, run: python src/backend/setup_rules.py")
    command = [
        semgrep_command(), "scan",
        "--config", str(RULES_DIR),
        "--json", "--quiet",
        "--metrics=off", "--disable-version-check",
        "--no-git-ignore",  # scan every file we wrote
        "--timeout", str(TIMEOUT_S),
        ".",
    ]
    done = subprocess.run(command, cwd=folder, capture_output=True, text=True, encoding="utf-8", errors="replace")
    try:
        return json.loads(done.stdout)
    except json.JSONDecodeError:
        raise RuntimeError("semgrep failed: " + done.stderr[-500:])


def scan_files(texts, files):
    # texts = {path: file content (bytes) after the commit}
    if not texts:
        return [], 0
    with tempfile.TemporaryDirectory() as tmp:
        for path, data in texts.items():
            target = Path(tmp) / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        # empty .semgrepignore: otherwise Semgrep skips folders like tests/ by default
        (Path(tmp) / ".semgrepignore").write_text("")
        output = run_semgrep(tmp)
    return alerts_on_added_lines(output, files), len(output.get("errors", []))
