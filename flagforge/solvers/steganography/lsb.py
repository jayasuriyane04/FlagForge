from __future__ import annotations

from ...utils.bytes_util import extract_strings

try:
    from PIL import Image
    _HAVE_PIL = True
except ImportError:  # pragma: no cover
    _HAVE_PIL = False


def have_pil() -> bool:
    return _HAVE_PIL


def _bits_to_bytes(bits: list[int]) -> bytes:
    n = len(bits) - (len(bits) % 8)
    out = bytearray()
    for i in range(0, n, 8):
        byte = 0
        for b in bits[i:i + 8]:
            byte = (byte << 1) | (b & 1)
        out.append(byte)
    return bytes(out)


def extract_lsb_variants(path, max_bits: int = 400_000) -> list[tuple[str, bytes]]:
    """Extract LSB planes in several common channel orders / bit positions.
    Returns list of (description, bytes). Pure-Python, deterministic."""
    if not _HAVE_PIL:
        return []
    try:
        img = Image.open(path)
        img = img.convert("RGBA") if img.mode in ("P", "LA") else img.convert("RGB") if img.mode not in ("RGB", "RGBA") else img
    except Exception:
        return []

    # Read raw interleaved channel bytes (R,G,B[,A],...) — stable across Pillow
    # versions, unlike the deprecated getdata().
    raw = img.tobytes()
    nch = len(img.getbands()) or 1
    npix = len(raw) // nch
    results: list[tuple[str, bytes]] = []

    # Channel selections to try.
    channel_sets = {
        "RGB": list(range(min(3, nch))),
        "R": [0],
        "G": [1] if nch > 1 else [0],
        "B": [2] if nch > 2 else [0],
    }
    for name, chans in channel_sets.items():
        for msb_first in (True, False):
            bits: list[int] = []
            for p in range(npix):
                base = p * nch
                for ci in chans:
                    if ci < nch:
                        bits.append(raw[base + ci] & 1)
                if len(bits) >= max_bits:
                    break
            if not msb_first:
                # reverse bit order within each byte
                grouped = [bits[i:i + 8][::-1] for i in range(0, len(bits) - len(bits) % 8, 8)]
                bits = [b for g in grouped for b in g]
            data = _bits_to_bytes(bits)
            order = "msb" if msb_first else "lsb"
            results.append((f"lsb-{name}-{order}", data))
    return results


def lsb_candidates_text(path, min_len: int = 4) -> list[tuple[str, str]]:
    """Return (variant, joined-strings) for each LSB extraction that yields
    printable strings."""
    out = []
    for desc, data in extract_lsb_variants(path):
        strings = extract_strings(data, min_len=min_len, limit=500)
        if strings:
            out.append((desc, "\n".join(strings)))
    return out


def extract_wav_lsb(path, max_bits: int = 400_000) -> list[tuple[str, bytes]]:
    """Extract the LSB of each audio sample's low byte from a WAV file."""
    import wave
    try:
        with wave.open(str(path), "rb") as w:
            sw = w.getsampwidth()
            nframes = w.getnframes()
            frames = w.readframes(min(nframes, max_bits))
    except Exception:
        return []
    if sw < 1:
        return []
    bits = []
    for i in range(0, len(frames), sw):      # low byte of each sample (LE)
        bits.append(frames[i] & 1)
        if len(bits) >= max_bits:
            break
    return [("wav-lsb", _bits_to_bytes(bits))]


def wav_lsb_text(path, min_len: int = 4) -> list[tuple[str, str]]:
    out = []
    for desc, data in extract_wav_lsb(path):
        strings = extract_strings(data, min_len=min_len, limit=500)
        if strings:
            out.append((desc, "\n".join(strings)))
    return out


def trailing_data(data: bytes, kind: str) -> bytes:
    """Bytes appended after the logical end of an image (a classic hiding spot)."""
    if kind == "png":
        idx = data.rfind(b"IEND")
        if idx != -1:
            return data[idx + 8:]          # IEND type + 4-byte CRC
    elif kind == "jpeg":
        idx = data.rfind(b"\xff\xd9")
        if idx != -1:
            return data[idx + 2:]
    return b""
