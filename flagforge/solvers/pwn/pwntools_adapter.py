"""Optional pwntools integration: accurate checksec and ROP gadget discovery.

pwntools is an optional extra (`pip install flagforge[pwn]`). Everything here
degrades to empty results when it is not installed, so the pwn solver keeps
working with its built-in static heuristics.
"""
from __future__ import annotations

import logging
from pathlib import Path


def have_pwntools() -> bool:
    try:
        import pwnlib.elf  # noqa: F401
        return True
    except Exception:
        return False


def _quiet():
    logging.getLogger("pwnlib").setLevel(logging.ERROR)


def checksec(path: Path) -> dict:
    """Accurate ELF security properties via pwntools (NX/PIE/canary/RELRO)."""
    try:
        _quiet()
        from pwnlib.elf import ELF
        elf = ELF(str(path), checksec=False)
        return {
            "arch": elf.arch,
            "bits": elf.bits,
            "nx": bool(elf.nx),
            "canary": bool(elf.canary),
            "pie": bool(elf.pie),
            "relro": elf.relro,                       # None | "Partial" | "Full"
            "symbols": sorted(elf.symbols.keys())[:50] if elf.symbols else [],
        }
    except Exception as exc:  # malformed binaries / arch issues
        return {"error": str(exc)}


def rop_gadgets(path: Path, limit: int = 15) -> list[str]:
    """Discover a handful of ROP gadgets (best-effort)."""
    try:
        _quiet()
        from pwnlib.elf import ELF
        from pwnlib.rop import ROP
        elf = ELF(str(path), checksec=False)
        rop = ROP(elf)
        out = []
        for addr, g in list(rop.gadgets.items())[:limit]:
            insns = "; ".join(g.insns) if hasattr(g, "insns") else str(g)
            out.append(f"0x{addr:x}: {insns}")
        return out
    except Exception:
        return []
