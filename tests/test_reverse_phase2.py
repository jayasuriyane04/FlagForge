"""Phase 2 reverse: ELF parsing of a crafted binary + behaviour analysis."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "challenges"))
import generate  # noqa: E402  (test fixture builder; no side effects on import)

from flagforge.solvers.reverse.static_analysis import analyze_binary, elf_summary


def test_minimal_elf_parses_rodata(tmp_path):
    elf = generate.make_minimal_elf(b"hello\x00flag{rodata_flag}\x00world\x00")
    p = tmp_path / "bin"
    p.write_bytes(elf)
    info = elf_summary(p)
    assert "error" not in info or not info["error"]
    assert info.get("arch") == "x64"
    assert any("flag{rodata_flag}" in s for s in info["rodata_strings"])
    assert ".rodata" in info["sections"]


def test_analyze_binary_detects_comparison_and_danger():
    info = {
        "symbols": ["main", "strcmp", "printf"],
        "imports": ["libc.so:system"],
        "rodata_strings": ["supersecret", "Enter the password here please"],
    }
    res = analyze_binary(info)
    assert res["compares_input"] is True
    assert "strcmp" in res["comparisons"]
    assert "system" in res["dangerous"]
    assert "supersecret" in res["hardcoded_candidates"]
    # strings with spaces are not treated as a single hardcoded value
    assert "Enter the password here please" not in res["hardcoded_candidates"]


def test_analyze_binary_no_symbols():
    res = analyze_binary({"rodata_strings": ["flag{x}"]})
    assert res["compares_input"] is False
    assert res["comparisons"] == []
