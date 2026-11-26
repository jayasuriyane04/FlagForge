from __future__ import annotations

from ...models import Category, FlagCandidate
from ..base import SolveContext, Solver, SolverResult


class MiscSolver(Solver):
    """Always-on baseline: a flag may simply be sitting in plain sight in a
    file or string. Cheap, runs first, and catches the easy wins."""

    name = "misc"
    categories = [Category.MISC]
    priority = 5

    def applicable(self, ctx: SolveContext) -> float:
        return 0.5   # always somewhat relevant

    def solve(self, ctx: SolveContext, params: dict) -> SolverResult:
        candidates: list[FlagCandidate] = []

        # 1) Description text.
        if ctx.challenge.description:
            candidates.extend(ctx.scan(ctx.challenge.description, "misc:description", 0.8))

        # 2) Every extracted string.
        for name, strings in ctx.recon.strings_by_artifact.items():
            blob = "\n".join(strings)
            candidates.extend(ctx.scan(blob, f"misc:strings[{name}]", 0.85))

        # 3) Raw bytes of small files (catches flags broken across string gaps).
        for art in ctx.challenge.files:
            if art.size and art.size <= 2_000_000:
                text = art.read_bytes(2_000_000).decode("utf-8", "replace")
                candidates.extend(ctx.scan(text, f"misc:raw[{art.name}]", 0.8))

        candidates = _dedupe(candidates)
        return SolverResult(
            ok=bool(candidates),
            summary=f"misc: scanned description + strings + raw bytes -> {len(candidates)} candidate(s)",
            candidates=candidates,
        )


def _dedupe(cands):
    seen = {}
    for c in cands:
        if c.value not in seen:
            seen[c.value] = c
    return list(seen.values())
