"""Phase 2 forensics: pcap, PNG text chunks, archives, PDF streams."""
import gzip
import struct
import zipfile
import zlib

from flagforge.solvers.forensics.parsers import (
    extract_archive,
    pdf_text,
    png_text_chunks,
    read_pcap,
)


def _make_pcap(payload: bytes) -> bytes:
    gh = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    rec = struct.pack("<IIII", 0, 0, len(payload), len(payload)) + payload
    return gh + rec


def test_read_pcap_extracts_payload():
    payloads = read_pcap(_make_pcap(b"flag{in_a_packet}"))
    assert payloads and payloads[0] == b"flag{in_a_packet}"


def test_read_pcap_rejects_non_pcap():
    assert read_pcap(b"not a pcap at all") == []


def test_png_text_chunks(tmp_path):
    from PIL import Image
    from PIL.PngImagePlugin import PngInfo
    meta = PngInfo()
    meta.add_text("secret", "flag{png_text}")
    p = tmp_path / "x.png"
    Image.new("RGB", (8, 8), (0, 0, 0)).save(p, pnginfo=meta)
    chunks = png_text_chunks(p.read_bytes())
    assert chunks.get("secret") == "flag{png_text}"


def test_extract_archive_zip(tmp_path):
    z = tmp_path / "a.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("inner.txt", "flag{zip}")
    out = extract_archive(z, tmp_path / "out")
    assert out
    assert any(p.read_text() == "flag{zip}" for p in out if p.suffix == ".txt")


def test_extract_archive_gzip(tmp_path):
    g = tmp_path / "d.gz"
    g.write_bytes(gzip.compress(b"flag{gz}"))
    out = extract_archive(g, tmp_path / "out")
    assert out and out[0].read_bytes() == b"flag{gz}"


def test_extract_archive_nested_zip(tmp_path):
    inner = tmp_path / "inner.zip"
    with zipfile.ZipFile(inner, "w") as zf:
        zf.writestr("deep.txt", "flag{nested}")
    outer = tmp_path / "outer.zip"
    with zipfile.ZipFile(outer, "w") as zf:
        zf.write(inner, "inner.zip")
    out = extract_archive(outer, tmp_path / "out")
    assert any(p.name == "deep.txt" for p in out)


def test_pdf_text_flate_stream():
    body = zlib.compress(b"BT (flag{pdf_stream}) Tj ET")
    data = b"%PDF-1.4\n5 0 obj\nstream\n" + body + b"\nendstream\nendobj\n"
    assert "flag{pdf_stream}" in pdf_text(data)
