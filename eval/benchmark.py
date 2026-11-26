"""Automated evaluation harness for FlagForge.

Runs every challenge under challenges/ that has a meta.json, solves it
autonomously, and scores the recovered flag against the expected one.

meta.json is read ONLY here (for scoring) — never by the solver.

Usage:
    python -m eval.benchmark                # run all
    python -m eval.benchmark --only crypto  # filter by category
    python -m eval.benchmark --json out.json
"""
from __future__ import annotations

import argparse
import json
import time
import uuid
from collections import defaultdict
from pathlib import Path

from flagforge.agents import Orchestrator
from flagforge.config import load_settings
from flagforge.config.settings import sessions_dir
from flagforge.ingest import ingest

ROOT = Path(__file__).resolve().parent.parent
CHALLENGES = ROOT / "challenges"


def find_challenges():
    for meta_path in sorted(CHALLENGES.glob("*/meta.json")):
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        yield meta_path.parent, meta


def run_one(cdir: Path, meta: dict, settings) -> dict:
    files = meta.get("files", [])
    # Single file -> pass it directly; multiple -> pass the directory.
    target = str(cdir / files[0]) if len(files) == 1 else str(cdir)

    run_id = uuid.uuid4().hex[:12]
    workdir = sessions_dir() / "bench" / run_id
    challenge = ingest(target, workdir, flag_format=meta.get("flag_format"))

    orch = Orchestrator(settings)
    t0 = time.monotonic()
    out = orch.solve(challenge, session_id=run_id)
    dt = time.monotonic() - t0

    expected = meta.get("expected_flag")
    got = out.result.flag
    correct = bool(got is not None and expected is not None and got.strip() == expected.strip())
    return {
        "name": cdir.name,
        "category": meta.get("category", "?"),
        "difficulty": meta.get("difficulty", "?"),
        "expected": expected,
        "got": got,
        "solved": out.result.solved,
        "correct": correct,
        "steps": len(out.result.steps),
        "candidates": len(out.result.candidates),
        "time_s": round(dt, 3),
        "llm_tokens": getattr(orch.llm, "tokens", 0) if orch.llm else 0,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", help="only run challenges of this category")
    ap.add_argument("--json", help="write full results to this path")
    args = ap.parse_args()

    settings = load_settings()
    results = []
    for cdir, meta in find_challenges():
        if args.only and meta.get("category") != args.only:
            continue
        print(f"[*] {cdir.name} ({meta.get('category')}) ...", end=" ", flush=True)
        res = run_one(cdir, meta, settings)
        results.append(res)
        status = "OK " if res["correct"] else ("solved?" if res["solved"] else "miss")
        print(f"{status}  got={res['got']!r}  ({res['time_s']}s, {res['steps']} steps)")

    if not results:
        print("No challenges found. Run: python challenges/generate.py")
        return

    _summary(results)
    if args.json:
        Path(args.json).write_text(json.dumps(results, indent=2), encoding="utf-8")
        print(f"\nresults written to {args.json}")


def _summary(results: list[dict]) -> None:
    total = len(results)
    correct = sum(1 for r in results if r["correct"])
    by_cat = defaultdict(lambda: [0, 0])
    by_diff = defaultdict(lambda: [0, 0])
    for r in results:
        by_cat[r["category"]][1] += 1
        by_diff[r["difficulty"]][1] += 1
        if r["correct"]:
            by_cat[r["category"]][0] += 1
            by_diff[r["difficulty"]][0] += 1

    steps = sum(r["steps"] for r in results)
    print("\n" + "=" * 56)
    print(f"  OVERALL SOLVE RATE : {correct}/{total}  ({100*correct/total:.0f}%)")
    print(f"  AVG TIME           : {sum(r['time_s'] for r in results)/total:.3f}s")
    print(f"  TOTAL / AVG STEPS  : {steps} / {steps/total:.1f}")
    print(f"  AVG CANDIDATES     : {sum(r['candidates'] for r in results)/total:.1f}")
    print(f"  LLM TOKENS USED    : {sum(r.get('llm_tokens', 0) for r in results)}")
    print("  BY CATEGORY:")
    for cat, (ok, n) in sorted(by_cat.items()):
        bar = "#" * ok + "-" * (n - ok)
        print(f"    {cat:16s} {ok}/{n}  {bar}")
    print("  BY DIFFICULTY:")
    for diff in ("easy", "medium", "hard"):
        if diff in by_diff:
            ok, n = by_diff[diff]
            print(f"    {diff:16s} {ok}/{n}")
    print("=" * 56)
    misses = [r["name"] for r in results if not r["correct"]]
    if misses:
        print("  MISSED:", ", ".join(misses))


if __name__ == "__main__":
    main()
