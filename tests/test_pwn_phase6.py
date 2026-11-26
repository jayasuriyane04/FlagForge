"""pwntools integration: checksec + ROP gadgets (optional extra)."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "challenges"))
import generate  # noqa: E402

from flagforge.solvers.pwn.pwntools_adapter import checksec, have_pwntools, rop_gadgets


def test_have_pwntools_is_bool():
    assert isinstance(have_pwntools(), bool)


def test_checksec_on_minimal_elf(tmp_path):
    if not have_pwntools():
        pytest.skip("pwntools not installed")
    p = tmp_path / "bin"
    p.write_bytes(generate.make_minimal_elf(b"flag{pwn}\x00"))
    cs = checksec(p)
    assert "error" not in cs
    assert cs["arch"] == "amd64"
    assert cs["bits"] == 64
    for key in ("nx", "pie", "canary", "relro"):
        assert key in cs


def test_rop_gadgets_returns_list(tmp_path):
    if not have_pwntools():
        pytest.skip("pwntools not installed")
    p = tmp_path / "bin"
    p.write_bytes(generate.make_minimal_elf(b"\x90\xc3flag{x}\x00"))
    assert isinstance(rop_gadgets(p), list)
