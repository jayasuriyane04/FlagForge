from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Artifact:
    """A single file belonging to a challenge (original or extracted)."""

    path: Path
    size: int = 0
    sha256: str = ""
    # Best-guess human file type, e.g. "ELF 64-bit", "PNG image", "ASCII text".
    file_type: str = "unknown"
    # Short magic/mime token used by the classifier, e.g. "elf", "png", "zip".
    kind: str = "unknown"
    is_dir: bool = False
    # Where this artifact came from, e.g. "input", "zip:challenge.zip".
    origin: str = "input"

    @classmethod
    def from_path(cls, path: Path, origin: str = "input") -> "Artifact":
        path = Path(path)
        is_dir = path.is_dir()
        size = 0 if is_dir else path.stat().st_size
        sha = "" if is_dir else _sha256_file(path)
        return cls(path=path, size=size, sha256=sha, is_dir=is_dir, origin=origin)

    @property
    def name(self) -> str:
        return self.path.name

    def read_bytes(self, limit: int | None = None) -> bytes:
        if self.is_dir:
            return b""
        with open(self.path, "rb") as fh:
            return fh.read() if limit is None else fh.read(limit)


def _sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


@dataclass
class Challenge:
    """A challenge presented to FlagForge.

    Either `artifacts` (file based) or `description` (natural language) — or
    both — will be populated.
    """

    source: str                       # original user input (path or text tag)
    workdir: Path                      # isolated working copy directory
    artifacts: list[Artifact] = field(default_factory=list)
    description: str | None = None
    # Hints the user supplied up front.
    flag_format: str | None = None     # e.g. "FLAG{...}" or a regex
    hints: list[str] = field(default_factory=list)

    @property
    def has_files(self) -> bool:
        return any(not a.is_dir for a in self.artifacts)

    @property
    def files(self) -> list[Artifact]:
        return [a for a in self.artifacts if not a.is_dir]
