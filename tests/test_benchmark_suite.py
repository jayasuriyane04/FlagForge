"""CI gate: the entire bundled benchmark suite must solve correctly."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from flagforge.config import load_settings


def test_full_benchmark_suite(tmp_path, monkeypatch):
    # Isolate runtime data (sessions/workdirs) into tmp.
    monkeypatch.setenv("FLAGFORGE_HOME", str(tmp_path / "ff"))
    from eval.benchmark import find_challenges, run_one

    settings = load_settings()
    results = [run_one(cdir, meta, settings) for cdir, meta in find_challenges()]
    assert results, "no challenges found (run: python challenges/generate.py)"

    unsolved = [r["name"] for r in results if not r["correct"]]
    assert not unsolved, f"benchmark regressions: {unsolved}"

    # Every recovered flag must exactly match its (harness-only) expected flag.
    for r in results:
        assert r["got"] == r["expected"], (r["name"], r["got"], r["expected"])
