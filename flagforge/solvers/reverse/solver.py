from __future__ import annotations

from ...models import Category, FlagCandidate
from ...tools import run_command
from ..base import SolveContext, Solver, SolverResult
from .static_analysis import analyze_binary, elf_summary, pe_summary


class ReverseSolver(Solver):
    name = "reverse"
    categories = [Category.REVERSE]
    priority = 35

    def applicable(self, ctx: SolveContext) -> float:
        kinds = {a.kind for a in ctx.challenge.files}
        score = 0.0
        if "elf" in kinds or "pe" in kinds:
            score = 0.7
        desc = (ctx.challenge.description or "").lower()
        if any(w in desc for w in ("binary", "elf", "executable", "reverse", "decompile",
                                   "disassemble", "password check", "hardcoded")):
            score = max(score, 0.6)
        return score

    def solve(self, ctx: SolveContext, params: dict) -> SolverResult:
        candidates: list[FlagCandidate] = []
        notes: list[str] = []
        discoveries: dict = {}

        for art in ctx.challenge.files:
            if art.kind == "elf":
                info = elf_summary(art.path)
                behav = analyze_binary(info)
                discoveries[art.name] = {"arch": info.get("arch"), "bits": info.get("bits"),
                                         "symbols": len(info.get("symbols", [])),
                                         "comparisons": behav["comparisons"],
                                         "dangerous": behav["dangerous"]}
                notes.append(f"{art.name}: ELF {info.get('bits')}-bit {info.get('arch')}, "
                             f"{len(info.get('symbols', []))} symbol(s)")
                if behav["compares_input"]:
                    notes.append(f"{art.name}: compares input via {behav['comparisons']} "
                                 f"— likely hardcoded check; candidates: "
                                 f"{behav['hardcoded_candidates'][:5]}")
                if behav["dangerous"]:
                    notes.append(f"{art.name}: dangerous calls present: {behav['dangerous']}")
                blob = "\n".join(info.get("rodata_strings", []) + info.get("symbols", []))
                candidates.extend(ctx.scan(blob, f"reverse:elf-static[{art.name}]", 0.85))
            elif art.kind == "pe":
                info = pe_summary(art.path)
                behav = analyze_binary(info)
                discoveries[art.name] = {"imports": len(info.get("imports", [])),
                                         "comparisons": behav["comparisons"]}
                notes.append(f"{art.name}: PE, {len(info.get('imports', []))} import(s)")
                if behav["compares_input"]:
                    notes.append(f"{art.name}: compares input via {behav['comparisons']}")
                blob = "\n".join(info.get("imports", []) + info.get("sections", [])
                                 + info.get("rodata_strings", []))
                candidates.extend(ctx.scan(blob, f"reverse:pe-static[{art.name}]", 0.8))

            # Optional external disassembly for deeper string recovery.
            candidates.extend(self._external(ctx, art, notes))

        candidates = _dedupe(candidates)
        return SolverResult(
            ok=bool(candidates),
            summary=f"reverse: static analysis of {len(ctx.challenge.files)} file(s), "
                    f"{len(candidates)} candidate(s)",
            candidates=candidates, notes=notes, discoveries=discoveries,
        )

    def _external(self, ctx: SolveContext, art, notes: list[str]) -> list[FlagCandidate]:
        cands: list[FlagCandidate] = []
        reg = ctx.tools
        if art.kind not in ("elf", "pe"):
            return cands
        if reg.is_available("radare2"):
            exe = reg.get("radare2").resolved_path
            r = run_command([exe, "-q", "-c", "izzq", str(art.path)],
                            timeout=ctx.settings.command_timeout_s)
            if r.ok:
                cands.extend(ctx.scan(r.stdout, f"reverse:r2-strings[{art.name}]", 0.85))
                notes.append(f"radare2 string dump on {art.name}")
        elif reg.is_available("objdump"):
            exe = reg.get("objdump").resolved_path
            r = run_command([exe, "-s", "-j", ".rodata", str(art.path)],
                            timeout=ctx.settings.command_timeout_s)
            if r.ok:
                cands.extend(ctx.scan(r.stdout, f"reverse:objdump[{art.name}]", 0.8))
                notes.append(f"objdump .rodata on {art.name}")
        return cands


def _dedupe(cands):
    seen = {}
    for c in cands:
        if c.value not in seen:
            seen[c.value] = c
    return list(seen.values())
