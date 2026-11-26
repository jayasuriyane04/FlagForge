"""Memory-forensics helpers: dump detection, strings scan, vol command."""
from pathlib import Path

from flagforge.solvers.forensics.memory import (
    big_strings,
    build_vol_argv,
    have_volatility,
    is_memory_dump,
    vol_exe,
)


def test_is_memory_dump_by_extension(tmp_path):
    assert is_memory_dump(Path("image.raw"))
    assert is_memory_dump(Path("physmem.vmem"))
    assert not is_memory_dump(Path("notes.txt"))


def test_build_vol_argv():
    argv = build_vol_argv("vol", Path("dump.raw"), "windows.info.Info", ["--pid", "4"])
    assert argv[0] == "vol"
    assert "-f" in argv and "dump.raw" in argv[argv.index("-f") + 1]
    assert "windows.info.Info" in argv
    assert argv[-2:] == ["--pid", "4"]


def test_have_volatility_is_bool():
    assert isinstance(have_volatility(), bool)
    # vol_exe returns a path string or None
    assert vol_exe() is None or isinstance(vol_exe(), str)


def test_big_strings_finds_flag_beyond_small_caps(tmp_path):
    # Place the flag past 2 MB so it is only recoverable by the streaming scan.
    p = tmp_path / "dump.raw"
    p.write_bytes(b"\x00" * 2_500_000 + b"flag{memory_strings_win}" + b"\x00" * 128)
    text = big_strings(p)
    assert "flag{memory_strings_win}" in text


def test_big_strings_skips_short_runs(tmp_path):
    p = tmp_path / "d.raw"
    p.write_bytes(b"\x00ab\x00cd\x00" + b"longenoughstring" + b"\x00")
    text = big_strings(p, min_len=6)
    assert "longenoughstring" in text
    assert "ab" not in text.split()
