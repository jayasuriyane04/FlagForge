from __future__ import annotations

from ...models import Category, FlagCandidate
from ..base import SolveContext, Solver, SolverResult
from ..reverse.static_analysis import elf_summary
from .pwntools_adapter import checksec, have_pwntools, rop_gadgets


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

            # Accurate checksec + ROP gadgets via pwntools, when installed.
            if have_pwntools():
                cs = checksec(art.path)
                if "error" not in cs:
                    discoveries[art.name].update({k: cs[k] for k in
                                                  ("nx", "pie", "canary", "relro") if k in cs})
                    notes.append(f"{art.name}: checksec NX={cs.get('nx')} PIE={cs.get('pie')} "
                                 f"canary={cs.get('canary')} RELRO={cs.get('relro')}")
                    gadgets = rop_gadgets(art.path)
                    if gadgets:
                        discoveries[art.name]["rop_gadgets"] = len(gadgets)
                        notes.append(f"{art.name}: {len(gadgets)} ROP gadget(s), e.g. {gadgets[0]}")

            # Flags are sometimes embedded as a win-function string.
            blob = "\n".join(info.get("rodata_strings", []))
            candidates.extend(ctx.scan(blob, f"pwn:rodata[{art.name}]", 0.8))

        if not discoveries:
            return SolverResult.nothing("no ELF to analyse")

        # Dynamic analysis: run the binary inside the hardened sandbox (never
        # on the host). Some crackmes print the flag on execution.
        candidates.extend(self._dynamic(ctx, notes))

        return SolverResult(ok=bool(candidates),
                            summary=f"pwn: static triage of {len(discoveries)} ELF(s), "
                                    f"{len(candidates)} candidate(s)",
                            candidates=_dedupe(candidates), notes=notes, discoveries=discoveries)


    def _dynamic(self, ctx: SolveContext, notes: list[str]) -> list[FlagCandidate]:
        sandbox = ctx.sandbox
        if sandbox is None or not sandbox.can_run_untrusted():
            notes.append("dynamic execution skipped: no Docker sandbox available "
                         "(static triage only). Start Docker + build flagforge/sandbox.")
            return []
        out: list[FlagCandidate] = []
        for art in ctx.challenge.files:
            if art.kind != "elf":
                continue
            r = sandbox.run(["./" + art.name], workdir=art.path.parent,
                            timeout=min(ctx.settings.command_timeout_s, 20))
            if r.error:
                notes.append(f"sandbox: {r.error}")
                continue
            notes.append(f"sandbox ran {art.name} -> exit {r.exit_code}")
            out.extend(ctx.scan(r.combined, f"pwn:sandbox-run[{art.name}]", 0.85))
        return out


def _dedupe(cands):
    seen = {}
    for c in cands:
        if c.value not in seen:
            seen[c.value] = c
    return list(seen.values())
