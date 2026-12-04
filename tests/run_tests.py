"""Dependency-free runner for tests/test_*.py: plain assert functions and unittest.TestCase classes.

    python3 tests/run_tests.py                       all fast tests
    python3 tests/run_tests.py tests/test_score.py   only the named files
    CRR_SLOW=1 python3 tests/run_tests.py            also pwsh and network tests
"""
import importlib.util
import os
import sys
import traceback
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SLOW = {"test_powershell_redaction.py", "test_powershell_render.py", "test_powershell_apostrophe.py", "test_links.py"}


def _paths(args):
    if args:
        return [Path(a).resolve() for a in args]
    paths = sorted(HERE.glob("test_*.py"))
    if os.environ.get("CRR_SLOW") != "1":
        paths = [p for p in paths if p.name not in SLOW]
    return paths


def main(argv=None):
    sys.path[:0] = [str(ROOT), str(ROOT / "fixtures")]
    failed = passed = 0
    for path in _paths(sys.argv[1:] if argv is None else argv):
        spec = importlib.util.spec_from_file_location(path.stem, path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for name in sorted(n for n in dir(mod) if n.startswith("test_")):
            fn = getattr(mod, name)
            if not callable(fn):
                continue
            try:
                fn()
                passed += 1
            except Exception:
                failed += 1
                print(f"FAIL {path.name}::{name}")
                traceback.print_exc()
        suite = unittest.defaultTestLoader.loadTestsFromModule(mod)
        if suite.countTestCases():
            result = unittest.TextTestRunner(stream=open(os.devnull, "w"), verbosity=0).run(suite)
            bad = result.failures + result.errors
            for case, tb in bad:
                print(f"FAIL {path.name}::{case.id()}\n{tb}")
            failed += len(bad)
            passed += result.testsRun - len(bad)
    print(f"{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
