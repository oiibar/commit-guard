# Downloads the Semgrep rules used by the ML side and keeps only the security rules
# for our 5 languages, so the backend scans with exactly the same rules as training.
# Run once from the repo root:  python src/backend/setup_rules.py
import shutil
import subprocess
import tempfile
from pathlib import Path

import yaml

BACKEND = Path(__file__).resolve().parent
RULES_DIR = BACKEND / "semgrep_rules"
ML_CONFIG = BACKEND.parent / "ml" / "configs" / "main.yaml"
RULES_REPO = "https://github.com/semgrep/semgrep-rules"
LANGUAGES = ["python", "javascript", "typescript", "java", "php"]


def keep_security(doc):
    # same filter as src/ml/labeling/semgrep_scan.py: only rules with metadata.category == security
    if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list):
        return None
    keep = [r for r in doc["rules"] if isinstance(r, dict) and (r.get("metadata") or {}).get("category") == "security"]
    if not keep:
        return None
    return {**doc, "rules": keep}


def git(*args, cwd=None):
    subprocess.run(["git", *args], cwd=cwd, check=True)


def main():
    commit = yaml.safe_load(ML_CONFIG.read_text(encoding="utf-8"))["semgrep"]["rules_commit"]
    print("rules commit:", commit)

    with tempfile.TemporaryDirectory() as tmp:
        # download only this one commit of semgrep-rules
        git("init", "-q", tmp)
        git("remote", "add", "origin", RULES_REPO, cwd=tmp)
        git("fetch", "-q", "--depth", "1", "origin", commit, cwd=tmp)
        git("checkout", "-q", "FETCH_HEAD", cwd=tmp)

        shutil.rmtree(RULES_DIR, ignore_errors=True)
        total = 0
        for lang in LANGUAGES:
            count = 0
            for f in sorted(Path(tmp, lang).rglob("*")):
                if f.suffix not in {".yaml", ".yml"} or f.name.endswith((".test.yaml", ".test.yml")):
                    continue
                doc = keep_security(yaml.safe_load(f.read_text(encoding="utf-8")))
                if doc is None:
                    continue
                out = RULES_DIR / f.relative_to(tmp)
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=10**6), encoding="utf-8")
                count += len(doc["rules"])
            print(f"{lang}: {count} security rules")
            total += count
    print("total:", total, "rules in", RULES_DIR)


if __name__ == "__main__":
    main()
