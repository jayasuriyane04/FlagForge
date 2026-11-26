from __future__ import annotations

from ...models import Category, FlagCandidate
from ...tools import run_command
from ..base import Solver, SolveContext, SolverResult
from ...utils.bytes_util import extract_strings
from .lsb import lsb_candidates_text, wav_lsb_text, trailing_data, have_pil


class StegoSolver(Solver):
    name = "steganography"
    categories = [Category.STEGANOGRAPHY]
    priority = 30

    def applicable(self, ctx: SolveContext) -> float:
        kinds = {a.kind for a in ctx.challenge.files}
        score = 0.0
        if kinds & {"png", "bmp", "jpeg", "gif", "wav"}:
            score = 0.6
        desc = (ctx.challenge.description or "").lower()
        if any(w in desc for w in ("steg", "hidden", "lsb", "image", "spectrogram", "least significant")):
            score = max(score, 0.7)
        return score

    def solve(self, ctx: SolveContext, params: dict) -> SolverResult:
        candidates: list[FlagCandidate] = []
        notes: list[str] = []

        for art in ctx.challenge.files:
            if art.kind in ("png", "bmp") and have_pil():
                for variant, text in lsb_candidates_text(art.path):
                    found = ctx.scan(text, f"stego:{variant}[{art.name}]", 0.9)
                    candidates.extend(found)
                notes.append(f"LSB scan on {art.name} (RGB/R/G/B x msb/lsb)")
            elif art.kind in ("png", "bmp") and not have_pil():
                notes.append(f"{art.name}: install Pillow for LSB extraction")

            if art.kind == "wav":
                for variant, text in wav_lsb_text(art.path):
                    candidates.extend(ctx.scan(text, f"stego:{variant}[{art.name}]", 0.9))
                notes.append(f"WAV LSB scan on {art.name}")

            # Data appended after an image's logical EOF (PNG IEND / JPEG EOI).
            if art.kind in ("png", "jpeg"):
                tail = trailing_data(art.read_bytes(20_000_000), art.kind)
                if tail:
                    text = "\n".join(extract_strings(tail, limit=500))
                    found = ctx.scan(text, f"stego:trailing[{art.name}]", 0.9)
                    candidates.extend(found)
                    notes.append(f"{art.name}: {len(tail)} bytes appended after image EOF")

            candidates.extend(self._external(ctx, art, notes))

        candidates = _dedupe(candidates)
        return SolverResult(
            ok=bool(candidates),
            summary=f"stego: analysed {len(ctx.challenge.files)} file(s), {len(candidates)} candidate(s)",
            candidates=candidates,
            notes=notes,
        )

    def _external(self, ctx: SolveContext, art, notes: list[str]) -> list[FlagCandidate]:
        cands: list[FlagCandidate] = []
        reg = ctx.tools
        if art.kind in ("jpeg", "wav") and reg.is_available("steghide"):
            exe = reg.get("steghide").resolved_path
            # empty passphrase attempt only (non-destructive, local file)
            r = run_command([exe, "extract", "-sf", str(art.path), "-p", "",
                             "-xf", str(ctx.challenge.workdir / f"{art.name}.steghide.out")],
                            timeout=ctx.settings.command_timeout_s)
            if r.ok:
                notes.append(f"steghide extracted from {art.name}")
        if art.kind in ("png", "bmp") and reg.is_available("zsteg"):
            exe = reg.get("zsteg").resolved_path
            r = run_command([exe, "-a", str(art.path)], timeout=ctx.settings.command_timeout_s)
            if r.ok:
                cands.extend(ctx.scan(r.stdout, f"stego:zsteg[{art.name}]", 0.85))
                notes.append(f"zsteg scanned {art.name}")
        return cands


def _dedupe(cands):
    seen = {}
    for c in cands:
        if c.value not in seen:
            seen[c.value] = c
    return list(seen.values())
