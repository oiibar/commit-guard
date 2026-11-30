# Quick check that Semgrep and our filter work, without GitHub.
# Run from the repo root:  python src/backend/demo_scan.py
import time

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
for a in alerts:
    print(f"{a['alert_id']}  line {a['start_line']}  {a['severity']}  {a['rule_id']}")
if not alerts:
    print("no alerts (expected at least one on line 4)")
