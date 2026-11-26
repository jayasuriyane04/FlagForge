"""Pure-Python forensic parsers (no external tools required).

Covers the cases that most often hide CTF flags: packet payloads in pcaps,
PNG text chunks, compressed archives, and PDF content streams.
"""
from __future__ import annotations

import bz2
import gzip
import re
import struct
import tarfile
import zipfile
import zlib
from pathlib import Path

try:
    import pyzipper
    _HAVE_PYZIPPER = True
except ImportError:  # pragma: no cover
    _HAVE_PYZIPPER = False


# --- PCAP (classic libpcap) --------------------------------------------- #
def read_pcap(data: bytes) -> list[bytes]:
    """Return each captured packet's raw bytes. Supports both endiannesses of
    the classic pcap format (pcapng falls back to plain strings elsewhere)."""
    if len(data) < 24:
        return []
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        return []
    payloads: list[bytes] = []
    off = 24
    while off + 16 <= len(data) and len(payloads) < 100_000:
        _ts, _us, incl, _orig = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        incl = min(incl, len(data) - off)
        if incl <= 0:
            break
        payloads.append(data[off:off + incl])
        off += incl
    return payloads


# --- PNG text chunks ---------------------------------------------------- #
def png_text_chunks(data: bytes) -> dict[str, str]:
    """Extract tEXt / zTXt / iTXt chunk contents from a PNG."""
    out: dict[str, str] = {}
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return out
    off = 8
    while off + 8 <= len(data):
        (length,) = struct.unpack(">I", data[off:off + 4])
        ctype = data[off + 4:off + 8]
        off += 8
        chunk = data[off:off + length]
        off += length + 4  # + CRC
        try:
            if ctype == b"tEXt" and b"\x00" in chunk:
                k, v = chunk.split(b"\x00", 1)
                out[k.decode("latin1")] = v.decode("latin1", "replace")
            elif ctype == b"zTXt" and b"\x00" in chunk:
                k, rest = chunk.split(b"\x00", 1)
                out[k.decode("latin1")] = zlib.decompress(rest[1:]).decode("latin1", "replace")
            elif ctype == b"iTXt" and b"\x00" in chunk:
                k, rest = chunk.split(b"\x00", 1)
                comp_flag = rest[0] if rest else 0
                parts = rest[2:].split(b"\x00", 2)
                text = parts[2] if len(parts) == 3 else b""
                if comp_flag == 1:
                    text = zlib.decompress(text)
                out[k.decode("latin1")] = text.decode("utf-8", "replace")
        except (zlib.error, ValueError, IndexError):
            continue
        if ctype == b"IEND":
            break
    return out


# --- Recursive archive extraction --------------------------------------- #
_MAX_ARCHIVE_FILES = 1000
_MAX_ARCHIVE_BYTES = 500 * 1024 * 1024


def extract_archive(path: Path, dest: Path, depth: int = 0, max_depth: int = 3) -> list[Path]:
    """Extract zip/gz/bz2/tar, recursing into nested archives (bounded)."""
    path, dest = Path(path), Path(dest)
    if depth > max_depth:
        return []
    dest.mkdir(parents=True, exist_ok=True)
    extracted: list[Path] = []
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as zf:
                if any(i.flag_bits & 0x1 for i in zf.infolist()):
                    return []
                for m in zf.infolist()[:_MAX_ARCHIVE_FILES]:
                    target = (dest / m.filename).resolve()
                    if str(target).startswith(str(dest.resolve())):
                        zf.extract(m, dest)
                        if not m.is_dir():
                            extracted.append(dest / m.filename)
        elif tarfile.is_tarfile(path):
            with tarfile.open(path) as tf:
                for m in tf.getmembers()[:_MAX_ARCHIVE_FILES]:
                    target = (dest / m.name).resolve()
                    if m.isfile() and str(target).startswith(str(dest.resolve())):
                        tf.extract(m, dest, filter="data")
                        extracted.append(dest / m.name)
        elif path.suffix == ".gz" or path.read_bytes()[:2] == b"\x1f\x8b":
            out = dest / (path.stem or "decompressed")
            with gzip.open(path, "rb") as fh:
                out.write_bytes(fh.read(_MAX_ARCHIVE_BYTES))
            extracted.append(out)
        elif path.suffix == ".bz2" or path.read_bytes()[:3] == b"BZh":
            out = dest / (path.stem or "decompressed")
            out.write_bytes(bz2.decompress(path.read_bytes()))
            extracted.append(out)
    except (OSError, zipfile.BadZipFile, tarfile.TarError, EOFError, ValueError):
        return extracted

    # Recurse into any nested archives we just produced.
    nested = []
    for f in list(extracted):
        if f.is_file() and _looks_archive(f):
            nested.extend(extract_archive(f, dest / f"{f.name}_x", depth + 1, max_depth))
    return extracted + nested


def _looks_archive(path: Path) -> bool:
    try:
        head = path.read_bytes()[:4]
    except OSError:
        return False
    return head[:2] in (b"PK", b"\x1f\x8b") or head[:3] == b"BZh" or tarfile.is_tarfile(path)


# --- Password-protected ZIP cracking ------------------------------------ #
def is_encrypted_zip(path: Path) -> bool:
    try:
        with zipfile.ZipFile(path) as zf:
            return any(i.flag_bits & 0x1 for i in zf.infolist())
    except (zipfile.BadZipFile, OSError):
        return False


def _try_zip_password(path: Path, pw: str, dest: Path) -> bool:
    data = pw.encode()
    openers = []
    if _HAVE_PYZIPPER:
        openers.append(pyzipper.AESZipFile)   # AES + traditional ZipCrypto
    openers.append(zipfile.ZipFile)           # stdlib ZipCrypto
    for opener in openers:
        try:
            with opener(path) as zf:
                zf.setpassword(data)
                names = [i for i in zf.infolist() if not i.is_dir()]
                if not names:
                    return False
                zf.read(names[0])             # raises on wrong password / bad CRC
                dest.mkdir(parents=True, exist_ok=True)
                zf.extractall(dest)
                return True
        except Exception:
            continue
    return False


def crack_zip(path: Path, dest: Path, passwords, max_tries: int = 100_000):
    """Try each password; on success extract and return (password, files)."""
    path, dest = Path(path), Path(dest)
    for i, pw in enumerate(passwords):
        if i >= max_tries:
            break
        if _try_zip_password(path, pw, dest):
            files = [p for p in dest.rglob("*") if p.is_file()]
            return pw, files
    return None, []


# --- PDF content streams ------------------------------------------------ #
def pdf_text(data: bytes) -> str:
    """Decompress FlateDecode streams and gather readable content."""
    out: list[str] = []
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.S):
        raw = m.group(1)
        try:
            out.append(zlib.decompress(raw).decode("latin1", "replace"))
        except zlib.error:
            out.append(raw.decode("latin1", "replace"))
    # Also plain parenthesized text objects: (text) Tj
    for m in re.finditer(rb"\(([^)]{2,})\)\s*Tj", data):
        out.append(m.group(1).decode("latin1", "replace"))
    return "\n".join(out)
