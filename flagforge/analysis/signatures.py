from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Signature:
    kind: str
    human: str
    magic: bytes
    offset: int = 0
    ext: str = ""


# Ordered: more specific / longer magics first.
SIGNATURES: list[Signature] = [
    Signature("elf", "ELF binary", b"\x7fELF", ext=".elf"),
    Signature("pe", "PE/DOS executable", b"MZ", ext=".exe"),
    Signature("png", "PNG image", b"\x89PNG\r\n\x1a\n", ext=".png"),
    Signature("jpeg", "JPEG image", b"\xff\xd8\xff", ext=".jpg"),
    Signature("gif", "GIF image", b"GIF8", ext=".gif"),
    Signature("bmp", "BMP image", b"BM", ext=".bmp"),
    Signature("pdf", "PDF document", b"%PDF", ext=".pdf"),
    Signature("zip", "ZIP archive", b"PK\x03\x04", ext=".zip"),
    Signature("zip", "ZIP (empty/spanned)", b"PK\x05\x06", ext=".zip"),
    Signature("gzip", "gzip archive", b"\x1f\x8b", ext=".gz"),
    Signature("bzip2", "bzip2 archive", b"BZh", ext=".bz2"),
    Signature("xz", "xz archive", b"\xfd7zXZ\x00", ext=".xz"),
    Signature("7z", "7-Zip archive", b"7z\xbc\xaf\x27\x1c", ext=".7z"),
    Signature("rar", "RAR archive", b"Rar!\x1a\x07", ext=".rar"),
    Signature("tar", "tar archive", b"ustar", offset=257, ext=".tar"),
    Signature("wav", "WAV audio", b"RIFF", ext=".wav"),
    Signature("ogg", "OGG audio", b"OggS", ext=".ogg"),
    Signature("mp3", "MP3 audio", b"ID3", ext=".mp3"),
    Signature("pcap", "pcap capture", b"\xd4\xc3\xb2\xa1", ext=".pcap"),
    Signature("pcap", "pcap capture (be)", b"\xa1\xb2\xc3\xd4", ext=".pcap"),
    Signature("pcapng", "pcapng capture", b"\x0a\x0d\x0d\x0a", ext=".pcapng"),
    Signature("sqlite", "SQLite database", b"SQLite format 3\x00", ext=".sqlite"),
    Signature("class", "Java class", b"\xca\xfe\xba\xbe", ext=".class"),
]

# Signatures worth reporting as *embedded* when found past offset 0.
_EMBED = [s for s in SIGNATURES if s.kind in
          {"png", "jpeg", "gif", "zip", "gzip", "pdf", "elf", "rar", "7z", "bzip2", "wav"}]


def identify_kind(data: bytes) -> tuple[str, str]:
    """Return (kind, human) for the file's leading bytes."""
    for sig in SIGNATURES:
        end = sig.offset + len(sig.magic)
        if len(data) >= end and data[sig.offset:end] == sig.magic:
            return sig.kind, sig.human
    # text vs binary heuristic
    sample = data[:4096]
    if sample and all(b in b"\t\n\r" or 32 <= b < 127 for b in sample):
        return "text", "ASCII/UTF-8 text"
    return "unknown", "unknown / raw data"


def scan_embedded(data: bytes, skip_leading: bool = True) -> list[tuple[int, str, str]]:
    """Find known signatures appearing *inside* the data.
    Returns list of (offset, kind, human)."""
    hits: list[tuple[int, str, str]] = []
    for sig in _EMBED:
        start = 1 if skip_leading else 0
        idx = data.find(sig.magic, start)
        while idx != -1 and len(hits) < 200:
            hits.append((idx, sig.kind, sig.human))
            idx = data.find(sig.magic, idx + 1)
    hits.sort()
    return hits


def carve(data: bytes, out_dir, max_files: int = 20):
    """Very small file carver: write out byte ranges starting at each embedded
    signature up to the next one (or EOF). Returns list of written paths."""
    from pathlib import Path
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    hits = scan_embedded(data, skip_leading=True)
    written = []
    for i, (off, kind, _human) in enumerate(hits[:max_files]):
        end = hits[i + 1][0] if i + 1 < len(hits) else len(data)
        sig = next((s for s in SIGNATURES if s.kind == kind), None)
        ext = sig.ext if sig else ".bin"
        p = out_dir / f"carved_{off:08x}_{kind}{ext}"
        p.write_bytes(data[off:end])
        written.append(p)
    return written
