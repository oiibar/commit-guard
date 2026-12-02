# Quick check that Semgrep, the model and the risk level work, without GitHub.
# Run from src/backend:  python demo_scan.py
import time

from model import classify, risk_level
from scanner import scan_files

# a tiny "commit": one new Python file; line 4 runs a shell command built from user input
CODE = b"""import subprocess

def run(user_input):
    subprocess.call("ls " + user_input, shell=True)
"""
FILES = [{"file": "demo/app.py", "status": "added", "added_lines": [1, 2, 3, 4], "has_patch": True}]

start = time.perf_counter()
alerts, errors = scan_files({"demo/app.py": CODE}, FILES)
print(f"Semgrep took {time.perf_counter() - start:.1f} s, errors: {errors}")

request = {"commit": {"repo": "demo/demo", "sha": "demo", "message": "Add run helper"},
           "diff": "", "alerts": alerts, "files": {"demo/app.py": CODE.decode()}}
alerts, model_version, threshold = classify(request)
print(f"model: {model_version}, threshold: {threshold}")
for a in alerts:
    print(f"{a['alert_id']}  line {a['start_line']}  {a['severity']}  {a['label']} ({a['confidence']})  {a['rule_id']}")
print("risk level:", risk_level(alerts))
