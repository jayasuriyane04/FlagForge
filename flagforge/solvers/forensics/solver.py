from __future__ import annotations

import zipfile
from pathlib import Path

from ...models import Category, FlagCandidate
from ...analysis import scan_embedded, carve
from ...tools import run_command
from ..base import Solver, SolveContext, SolverResult


class ForensicsSolver(Solver):
    name = "forensics"
    categories = [Category.FORENSICS]
    priority = 25

    def applicable(self, ctx: SolveContext) -> float:
        score = 0.2
        hints = ctx.recon.category_hints()
        score += min(0.5, hints.get(Category.FORENSICS, 0.0))
        kinds = {a.kind for a in ctx.challenge.files}
        if kinds & {"zip", "gzip", "pcap", "pcapng", "pdf", "sqlite", "tar", "7z"}:
            score += 0.4
        if ctx.recon.embedded_signatures:
            score += 0.2
        return min(score, 1.0)

    def solve(self, ctx: SolveContext, params: dict) -> SolverResult:
        candidates: list[FlagCandidate] = []
        notes: list[str] = []
        written: list[Path] = []
        carve_dir = ctx.challenge.workdir / "_forensics"

        for art in ctx.challenge.files:
            data = art.read_bytes(20_000_000)

            # 1) Nested archive extraction.
            if art.kind == "zip":
                extracted, msg = _extract_zip(art.path, carve_dir / art.name)
                notes.append(msg)
                written.extend(extracted)
                for f in extracted:
                    candidates.extend(_scan_file(ctx, f, f"forensics:zip[{art.name}]"))

            # 2) Carve embedded files.
            embedded = scan_embedded(data)
            if embedded:
                notes.append(f"{art.name}: {len(embedded)} embedded signature(s): "
                             + ", ".join(f"{k}@0x{o:x}" for o, k, _ in embedded[:6]))
                carved = carve(data, carve_dir / f"{art.name}_carved")
                written.extend(carved)
                for f in carved:
                    candidates.extend(_scan_file(ctx, f, f"forensics:carved[{art.name}]"))

            # 3) Optional external tools (used only if installed).
            candidates.extend(_run_external(ctx, art, notes))

        candidates = _dedupe(candidates)
        return SolverResult(
            ok=bool(candidates),
            summary=f"forensics: {len(written)} file(s) extracted/carved, {len(candidates)} candidate(s)",
            candidates=candidates,
            notes=notes,
            artifacts_written=written,
        )


def _extract_zip(path: Path, dest: Path):
    try:
        with zipfile.ZipFile(path) as zf:
            if any(getattr(i, "flag_bits", 0) & 0x1 for i in zf.infolist()):
                return [], f"{path.name}: password-protected ZIP (needs cracking)"
            dest.mkdir(parents=True, exist_ok=True)
            zf.extractall(dest)
            files = [p for p in dest.rglob("*") if p.is_file()]
            return files, f"{path.name}: extracted {len(files)} file(s)"
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        return [], f"{path.name}: zip extraction failed ({exc})"


def _run_external(ctx: SolveContext, art, notes: list[str]) -> list[FlagCandidate]:
    cands: list[FlagCandidate] = []
    reg = ctx.tools
    if reg.is_available("exiftool"):
        exe = reg.get("exiftool").resolved_path
        r = run_command([exe, str(art.path)], timeout=ctx.settings.command_timeout_s)
        if r.ok:
            cands.extend(ctx.scan(r.stdout, f"forensics:exiftool[{art.name}]", 0.85))
            notes.append(f"exiftool parsed {art.name}")
    if reg.is_available("binwalk"):
        exe = reg.get("binwalk").resolved_path
        r = run_command([exe, str(art.path)], timeout=ctx.settings.command_timeout_s)
        if r.ok:
            notes.append(f"binwalk: {art.name} scanned")
    if art.kind in ("pcap", "pcapng") and reg.is_available("tshark"):
        exe = reg.get("tshark").resolved_path
        r = run_command([exe, "-r", str(art.path), "-T", "fields", "-e", "data.text"],
                        timeout=ctx.settings.command_timeout_s)
        if r.ok:
            cands.extend(ctx.scan(r.stdout, f"forensics:tshark[{art.name}]", 0.8))
            notes.append(f"tshark read {art.name}")
    return cands


def _scan_file(ctx: SolveContext, path: Path, source: str) -> list[FlagCandidate]:
    try:
        data = path.read_bytes()
    except OSError:
        return []
    return ctx.scan(data.decode("utf-8", "replace"), f"{source}:{path.name}", 0.85)


def _dedupe(cands):
    seen = {}
    for c in cands:
        if c.value not in seen:
            seen[c.value] = c
    return list(seen.values())
