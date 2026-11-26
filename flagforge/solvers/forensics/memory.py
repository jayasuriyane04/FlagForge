"""Optional memory-dump forensics via Volatility 3.

Uses the `vol` CLI (installed with the `flagforge[memory]` extra). When it is
unavailable, a streaming strings scan of the dump still runs, so plaintext
flags in memory are recovered with zero dependencies.
"""
from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

_MEM_EXT = {".raw", ".mem", ".vmem", ".dmp", ".lime", ".dump", ".vmss", ".vmsn", ".crash"}

# Quick, broadly-useful plugins (Volatility 3 auto-detects the OS).
DEFAULT_PLUGINS = ["banners.Banners", "windows.cmdline.CmdLine", "windows.envars.Envars"]


def is_memory_dump(path: Path, kind: str = "") -> bool:
    return Path(path).suffix.lower() in _MEM_EXT


def vol_exe(registry=None) -> str | None:
    """Locate the Volatility 3 `vol` CLI (PATH, then the active venv)."""
    if registry is not None and registry.is_available("volatility"):
        spec = registry.get("volatility")
        if spec and spec.resolved_path:
            return spec.resolved_path
    for name in ("vol", "vol.py", "vol.exe"):
        found = shutil.which(name)
        if found:
            return found
    for d in (os.path.join(sys.prefix, "Scripts"), os.path.join(sys.prefix, "bin")):
        for name in ("vol.exe", "vol"):
            cand = os.path.join(d, name)
            if os.path.isfile(cand):
                return cand
    return None


def have_volatility(registry=None) -> bool:
    return vol_exe(registry) is not None


def build_vol_argv(exe: str, dump: Path, plugin: str, extra: list[str] | None = None) -> list[str]:
    return [exe, "-q", "-f", str(dump), plugin, *(extra or [])]


def big_strings(path: Path, max_bytes: int = 30_000_000, min_len: int = 6,
                chunk: int = 1 << 20) -> str:
    """Stream a (possibly large) dump and collect printable ASCII runs."""
    out: list[str] = []
    cur = bytearray()
    read = 0
    try:
        with open(path, "rb") as fh:
            while read < max_bytes:
                block = fh.read(chunk)
                if not block:
                    break
                read += len(block)
                for b in block:
                    if 0x20 <= b < 0x7F:
                        cur.append(b)
                    else:
                        if len(cur) >= min_len:
                            out.append(cur.decode("ascii", "replace"))
                        cur.clear()
                if len(out) > 200_000:
                    break
    except OSError:
        return ""
    if len(cur) >= min_len:
        out.append(cur.decode("ascii", "replace"))
    return "\n".join(out)
