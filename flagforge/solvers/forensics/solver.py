from __future__ import annotations

from pathlib import Path

from ...analysis import carve, scan_embedded
from ...models import Category, FlagCandidate
from ...tools import run_command
from ..base import SolveContext, Solver, SolverResult
from ..hashing.crack import default_wordlists, iter_wordlist
from .memory import (
    DEFAULT_PLUGINS,
    big_strings,
    build_vol_argv,
    have_volatility,
    is_memory_dump,
    vol_exe,
)
from .parsers import (
    crack_zip,
    extract_archive,
    is_encrypted_zip,
    pdf_text,
    png_text_chunks,
    read_pcap,
)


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
        if any(is_memory_dump(a.path) for a in ctx.challenge.files):
            score += 0.5
        desc = (ctx.challenge.description or "").lower()
        if any(w in desc for w in ("memory", "volatility", "dump", "pcap", "forensic")):
            score += 0.3
        return min(score, 1.0)

    def solve(self, ctx: SolveContext, params: dict) -> SolverResult:
        candidates: list[FlagCandidate] = []
        notes: list[str] = []
        written: list[Path] = []
        carve_dir = ctx.challenge.workdir / "_forensics"

        for art in ctx.challenge.files:
            data = art.read_bytes(20_000_000)

            # 0) Password-protected ZIP: crack with the wordlist, then extract.
            if art.kind == "zip" and is_encrypted_zip(art.path):
                import itertools
                words = iter_wordlist(list(ctx.settings.wordlists) + default_wordlists())
                pw, files = crack_zip(art.path, carve_dir / f"{art.name}_pw",
                                      itertools.islice(words, 20_000))
                if pw is not None:
                    notes.append(f"{art.name}: cracked ZIP password = '{pw}'")
                    written.extend(files)
                    for f in files:
                        candidates.extend(_scan_file(ctx, f, f"forensics:zipcrack[{art.name}]"))
                else:
                    notes.append(f"{art.name}: encrypted ZIP, password not in wordlist")
                continue

            # 1) Recursive archive extraction (zip/gz/bz2/tar, nested).
            if art.kind in ("zip", "gzip", "bzip2", "tar", "7z"):
                extracted = extract_archive(art.path, carve_dir / f"{art.name}_x")
                if extracted:
                    notes.append(f"{art.name}: extracted {len(extracted)} file(s) (recursive)")
                written.extend(extracted)
                for f in extracted:
                    candidates.extend(_scan_file(ctx, f, f"forensics:archive[{art.name}]"))

            # 1b) Format-specific parsers (pure Python).
            if art.kind in ("pcap",):
                payloads = read_pcap(data)
                if payloads:
                    joined = b"\n".join(payloads).decode("utf-8", "replace")
                    candidates.extend(ctx.scan(joined, f"forensics:pcap[{art.name}]", 0.85))
                    notes.append(f"{art.name}: parsed {len(payloads)} packet payload(s)")
            if art.kind == "png":
                chunks = png_text_chunks(data)
                if chunks:
                    blob = "\n".join(f"{k}={v}" for k, v in chunks.items())
                    candidates.extend(ctx.scan(blob, f"forensics:png-text[{art.name}]", 0.9))
                    notes.append(f"{art.name}: PNG text chunks: {', '.join(chunks)}")
            if art.kind == "pdf":
                text = pdf_text(data)
                if text:
                    candidates.extend(ctx.scan(text, f"forensics:pdf[{art.name}]", 0.85))
                    notes.append(f"{art.name}: extracted PDF stream text")

            # Memory dumps: streaming strings scan + Volatility 3 plugins.
            desc = (ctx.challenge.description or "").lower()
            if is_memory_dump(art.path) or any(w in desc for w in ("memory", "volatility", " dump")):
                candidates.extend(self._memory(ctx, art, notes))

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

    def _memory(self, ctx: SolveContext, art, notes: list[str]) -> list[FlagCandidate]:
        cands: list[FlagCandidate] = []
        # 1) Streaming strings scan (works without Volatility).
        strings_blob = big_strings(art.path)
        if strings_blob:
            cands.extend(ctx.scan(strings_blob, f"forensics:memstrings[{art.name}]", 0.8))
            notes.append(f"{art.name}: memory strings scanned ({len(strings_blob)} chars)")
        # 2) Volatility 3 plugins, when the `vol` CLI is installed.
        if have_volatility(ctx.tools):
            exe = vol_exe(ctx.tools)
            ran = 0
            for plugin in DEFAULT_PLUGINS:
                r = run_command(build_vol_argv(exe, art.path, plugin),
                                timeout=max(ctx.settings.command_timeout_s, 120))
                if r.ok and r.combined.strip():
                    cands.extend(ctx.scan(r.combined, f"forensics:vol[{plugin}][{art.name}]", 0.85))
                    ran += 1
            notes.append(f"{art.name}: ran {ran}/{len(DEFAULT_PLUGINS)} Volatility plugin(s)")
        else:
            notes.append(f"{art.name}: memory dump — install Volatility 3 "
                         "(flagforge[memory]) for plugin analysis")
        return cands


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
