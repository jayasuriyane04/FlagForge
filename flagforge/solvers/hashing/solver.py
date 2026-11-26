from __future__ import annotations

import hashlib

from ...models import Category, FlagCandidate
from ..base import Solver, SolveContext, SolverResult
from .identify import find_hashes
from .crack import crack, default_wordlists
from .external import run_john, run_hashcat


class HashingSolver(Solver):
    name = "hashing"
    categories = [Category.HASHING]
    priority = 20

    def applicable(self, ctx: SolveContext) -> float:
        score = 0.0
        text = _all_text(ctx)
        hashes = find_hashes(text)
        if hashes:
            score = min(0.9, 0.4 + 0.1 * len(hashes))
        desc = (ctx.challenge.description or "").lower()
        if any(w in desc for w in ("hash", "md5", "sha", "crack", "ntlm", "bcrypt")):
            score = max(score, 0.6)
        return score

    def solve(self, ctx: SolveContext, params: dict) -> SolverResult:
        text = _all_text(ctx)
        hashes = find_hashes(text)
        if not hashes:
            return SolverResult.nothing("no hash-like tokens found")

        candidates: list[FlagCandidate] = []
        notes: list[str] = []
        cracked = 0
        wordlists = list(ctx.settings.wordlists) + default_wordlists()
        for info in hashes[:50]:
            if not info.crackable_here:
                ext = self._external_crack(ctx, info, wordlists, notes)
                if ext:
                    cracked += 1
                    candidates.append(ext)
                else:
                    notes.append(f"{info.value[:20]}… identified as {', '.join(info.candidates)} "
                                 f"(needs {_ext_tool(info.candidates)})")
                continue
            res = crack(info.value, info.candidates, wordlists)
            if res:
                cracked += 1
                # Cryptographic proof: digest(plaintext) == hash.
                evidence = f"{res.algo}('{res.plaintext}') == {res.hash_value}"
                notes.append(f"CRACKED {res.hash_value[:16]}… ({res.algo}) = '{res.plaintext}'")
                # The plaintext may BE the flag, or contain one.
                found = ctx.scan(res.plaintext, f"hashing:{res.algo}", confidence=0.95)
                candidates.extend(found)
                if not found:
                    candidates.append(FlagCandidate(
                        value=res.plaintext,
                        source=f"hashing:{res.algo}-crack",
                        confidence=0.85,
                        verified=True,          # verified by the hash itself
                        evidence=evidence,
                    ))
            else:
                notes.append(f"{info.value[:16]}… ({', '.join(info.candidates)}) not in wordlist")

        summary = f"hashing: {len(hashes)} hash(es), {cracked} cracked, {len(candidates)} candidate(s)"
        return SolverResult(ok=bool(candidates), summary=summary,
                            candidates=candidates, notes=notes,
                            discoveries={"hashes_found": len(hashes), "cracked": cracked})


    def _external_crack(self, ctx: SolveContext, info, wordlists, notes):
        """Use John/Hashcat for formats hashlib can't handle, if installed."""
        reg = ctx.tools
        algo = info.candidates[0]
        timeout = max(ctx.settings.command_timeout_s, 120)
        for tool, runner in (("john", run_john), ("hashcat", run_hashcat)):
            if not reg.is_available(tool):
                continue
            exe = reg.get(tool).resolved_path
            try:
                cracked = runner(exe, [info.value], algo, wordlists, timeout)
            except Exception as exc:
                notes.append(f"{tool} failed on {info.value[:16]}…: {exc}")
                continue
            # Match the cracked plaintext back to this hash (tools may key by
            # the full hash or a username field).
            for key, pt in cracked.items():
                if key in info.value or info.value in key or len(cracked) == 1:
                    notes.append(f"{tool} CRACKED {info.value[:16]}… ({algo}) = '{pt}'")
                    found = ctx.scan(pt, f"hashing:{tool}-{algo}", 0.95)
                    if found:
                        return found[0]
                    return FlagCandidate(value=pt, source=f"hashing:{tool}-{algo}",
                                         confidence=0.9, verified=True,
                                         evidence=f"{tool} cracked {algo}: {info.value[:24]}…")
        return None


def _ext_tool(algos: list[str]) -> str:
    if any(a in ("bcrypt", "sha256crypt", "sha512crypt", "md5crypt") for a in algos):
        return "john/hashcat"
    return "hashcat"


def _all_text(ctx: SolveContext) -> str:
    parts = []
    if ctx.challenge.description:
        parts.append(ctx.challenge.description)
    for strings in ctx.recon.strings_by_artifact.values():
        parts.extend(strings)
    for art in ctx.challenge.files:
        if art.size and art.size <= 100_000 and art.kind in ("text", "unknown"):
            parts.append(art.read_bytes(100_000).decode("utf-8", "replace"))
    return "\n".join(parts)
