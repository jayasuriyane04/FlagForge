from __future__ import annotations

import shutil
import zipfile
from pathlib import Path

from .models import Artifact, Challenge
from .analysis import identify_kind
from .utils.logging import get_logger

log = get_logger("ingest")

_MAX_EXTRACT_FILES = 500
_MAX_EXTRACT_BYTES = 500 * 1024 * 1024    # 500 MB zip-bomb guard


def ingest(
    input_path: str | None,
    workdir: Path,
    description: str | None = None,
    flag_format: str | None = None,
    hints: list[str] | None = None,
) -> Challenge:
    """Build a Challenge. Originals are copied into ``workdir/original`` and
    never modified; archives are extracted into ``workdir/extracted``."""
    workdir.mkdir(parents=True, exist_ok=True)
    original_dir = workdir / "original"
    extracted_dir = workdir / "extracted"
    original_dir.mkdir(exist_ok=True)

    challenge = Challenge(
        source=input_path or f"description:{(description or '')[:40]}",
        workdir=workdir,
        description=description,
        flag_format=flag_format,
        hints=hints or [],
    )

    if not input_path:
        return challenge

    src = Path(input_path)
    if not src.exists():
        raise FileNotFoundError(f"input path does not exist: {src}")

    collected: list[Path] = []
    if src.is_dir():
        for p in sorted(src.rglob("*")):
            if p.is_file():
                rel = p.relative_to(src)
                dest = original_dir / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, dest)
                collected.append(dest)
    else:
        dest = original_dir / src.name
        shutil.copy2(src, dest)
        collected.append(dest)

    # Build artifacts + extract archives one level.
    for path in collected:
        art = _make_artifact(path, origin="input")
        challenge.artifacts.append(art)
        if art.kind == "zip":
            sub = extracted_dir / path.stem
            for exp in _extract_zip(path, sub):
                challenge.artifacts.append(_make_artifact(exp, origin=f"zip:{path.name}"))

    log.info("ingested %d artifact(s) from %s", len(challenge.artifacts), input_path)
    return challenge


def _make_artifact(path: Path, origin: str) -> Artifact:
    art = Artifact.from_path(path, origin=origin)
    try:
        head = art.read_bytes(8192)
        art.kind, art.file_type = identify_kind(head)
    except OSError:
        art.kind, art.file_type = "unknown", "unreadable"
    return art


def _extract_zip(path: Path, dest: Path) -> list[Path]:
    out: list[Path] = []
    try:
        with zipfile.ZipFile(path) as zf:
            total = sum(i.file_size for i in zf.infolist())
            if total > _MAX_EXTRACT_BYTES or len(zf.infolist()) > _MAX_EXTRACT_FILES:
                log.warning("skipping oversized/zip-bomb archive: %s", path.name)
                return out
            if any(i.flag_bits & 0x1 for i in zf.infolist()):
                log.info("%s is password protected; leaving for solver", path.name)
                return out
            dest.mkdir(parents=True, exist_ok=True)
            for member in zf.infolist():
                # Path-traversal guard.
                target = (dest / member.filename).resolve()
                if not str(target).startswith(str(dest.resolve())):
                    log.warning("skipping unsafe zip member: %s", member.filename)
                    continue
                zf.extract(member, dest)
                if not member.is_dir():
                    out.append(dest / member.filename)
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        log.warning("zip extraction failed for %s: %s", path.name, exc)
    return out
