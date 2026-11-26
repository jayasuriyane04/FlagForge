"""Phase 4 stego: WAV LSB extraction + trailing-data after image EOF."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "challenges"))
import generate  # noqa: E402

from flagforge.solvers.steganography.lsb import extract_wav_lsb, trailing_data


def test_wav_lsb_roundtrip(tmp_path):
    p = tmp_path / "s.wav"
    generate.make_wav_lsb(b"flag{wav_lsb}\x00", p)
    out = extract_wav_lsb(p)
    assert out
    data = out[0][1]
    assert b"flag{wav_lsb}" in data


def test_trailing_data_png():
    data = b"\x89PNG\r\n\x1a\n" + b"....IEND" + b"\x00\x00\x00\x00" + b"APPENDEDFLAG"
    assert trailing_data(data, "png") == b"APPENDEDFLAG"


def test_trailing_data_jpeg():
    data = b"\xff\xd8\xff" + b"imagedata" + b"\xff\xd9" + b"hidden"
    assert trailing_data(data, "jpeg") == b"hidden"


def test_trailing_data_none_when_absent():
    assert trailing_data(b"no image markers here", "png") == b""
