from __future__ import annotations

from ...models import Category, FlagCandidate
from ..base import Solver, SolveContext, SolverResult
from ..reverse.static_analysis import elf_summary


class PwnSolver(Solver):
    """Static binary-exploitation triage. Reports security properties
    (checksec-style) and dangerous imports. Actual exploit execution requires
    the Docker sandbox + pwntools (Phase 4); this solver never runs an
    untrusted binary outside the sandbox."""

    name = "pwn"
    categories = [Category.PWN]
    priority = 45

    def applicable(self, ctx: SolveContext) -> float:
        kinds = {a.kind for a in ctx.challenge.files}
        score = 0.0
        if "elf" in kinds:
            score = 0.5
        desc = (ctx.challenge.description or "").lower()
        if any(w in desc for w in ("overflow", "pwn", "rop", "format string", "canary",
                                   "shellcode", "exploit", "buffer")):
            score = max(score, 0.6)
        return score

    def solve(self, ctx: SolveContext, params: dict) -> SolverResult:
        candidates: list[FlagCandidate] = []
        notes: list[str] = []
        discoveries: dict = {}

        risky = {"gets", "strcpy", "strcat", "sprintf", "scanf", "system", "memcpy",
                 "read", "printf", "fprintf", "vprintf"}

        for art in ctx.challenge.files:
            if art.kind != "elf":
                continue
            info = elf_summary(art.path)
            syms = set(info.get("symbols", []))
            props = {
                "nx": "GNU_STACK not executable (heuristic)" ,
                "canary": "__stack_chk_fail" in syms,
                "pie": info.get("type") == "ET_DYN",
            }
            found_risky = sorted(risky & syms)
            discoveries[art.name] = {"canary": props["canary"], "pie": props["pie"],
                                     "risky_calls": found_risky}
            notes.append(f"{art.name}: PIE={props['pie']} canary={props['canary']} "
                         f"risky={found_risky or 'none'}")
            if "printf" in found_risky and "format" in (ctx.challenge.description or "").lower():
                notes.append(f"{art.name}: printf present — possible format-string vector")
            if any(w in found_risky for w in ("gets", "strcpy", "scanf")):
                notes.append(f"{art.name}: unbounded input call present — possible stack overflow")
            # Flags are sometimes embedded as a win-function string.
            blob = "\n".join(info.get("rodata_strings", []))
            candidates.extend(ctx.scan(blob, f"pwn:rodata[{art.name}]", 0.8))

        if not discoveries:
            return SolverResult.nothing("no ELF to analyse")

        notes.append("Exploit execution is sandbox-only (Phase 4): see `flagforge` sandbox docs.")
        return SolverResult(ok=bool(candidates),
                            summary=f"pwn: static triage of {len(discoveries)} ELF(s), "
                                    f"{len(candidates)} candidate(s)",
                            candidates=_dedupe(candidates), notes=notes, discoveries=discoveries)


def _dedupe(cands):
    seen = {}
    for c in cands:
        if c.value not in seen:
            seen[c.value] = c
    return list(seen.values())
