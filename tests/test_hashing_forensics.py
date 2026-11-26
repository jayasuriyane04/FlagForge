"""Unit tests for hashing + forensics primitives."""
import hashlib
import zipfile

from flagforge.analysis.signatures import carve, identify_kind, scan_embedded
from flagforge.solvers.hashing.crack import crack
from flagforge.solvers.hashing.identify import find_hashes, identify


def test_identify_md5_and_sha256():
    assert "md5" in identify("d41d8cd98f00b204e9800998ecf8427e").candidates
    assert "sha256" in identify(hashlib.sha256(b"x").hexdigest()).candidates


def test_find_hashes_in_text():
    h = hashlib.md5(b"password").hexdigest()
    found = find_hashes(f"the hash is {h} ok")
    assert any(info.value == h for info in found)


def test_crack_md5_dictionary():
    h = hashlib.md5(b"password123").hexdigest()
    res = crack(h, ["md5"])
    assert res is not None and res.plaintext == "password123"


def test_crack_returns_none_when_not_in_wordlist():
    h = hashlib.sha256(b"this_is_not_in_any_wordlist_xyz").hexdigest()
    assert crack(h, ["sha256"]) is None


def test_identify_kind_magic_bytes():
    assert identify_kind(b"\x89PNG\r\n\x1a\n...")[0] == "png"
    assert identify_kind(b"\x7fELF\x02\x01...")[0] == "elf"
    assert identify_kind(b"PK\x03\x04...")[0] == "zip"
    assert identify_kind(b"hello world this is text")[0] == "text"


def test_scan_embedded_finds_inner_png(tmp_path):
    data = b"JUNKHEADER" + b"\x89PNG\r\n\x1a\n" + b"rest of png data"
    hits = scan_embedded(data)
    assert any(kind == "png" for _, kind, _ in hits)


def test_carve_writes_files(tmp_path):
    data = b"AAAA" + b"\x89PNG\r\n\x1a\n" + b"PNGBODY" + b"PK\x03\x04" + b"ZIPBODY"
    written = carve(data, tmp_path)
    assert written and all(p.exists() for p in written)


def test_zip_extraction_flow(tmp_path):
    z = tmp_path / "a.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("inner.txt", "flag{zip_inside}")
    with zipfile.ZipFile(z) as zf:
        assert "inner.txt" in zf.namelist()
