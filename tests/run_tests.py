"""Minimal runner for environments without pytest: python tests/run_tests.py"""
import importlib.util, sys, traceback
from pathlib import Path

failed = passed = 0
for f in sorted(Path(__file__).parent.glob("test_*.py")):
    spec = importlib.util.spec_from_file_location(f.stem, f)
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    for name in dir(mod):
        if name.startswith("test_"):
            try:
                getattr(mod, name)(); passed += 1; print(f"PASS {f.name}::{name}")
            except Exception:
                failed += 1; print(f"FAIL {f.name}::{name}"); traceback.print_exc()
print(f"\n{passed} passed, {failed} failed"); sys.exit(1 if failed else 0)
