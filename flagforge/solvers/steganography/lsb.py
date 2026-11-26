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

    pixels = list(img.getdata())
    nch = len(pixels[0]) if pixels and isinstance(pixels[0], (tuple, list)) else 1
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
            for px in pixels:
                vals = px if isinstance(px, (tuple, list)) else (px,)
                for ci in chans:
                    if ci < len(vals):
                        bits.append(vals[ci] & 1)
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
