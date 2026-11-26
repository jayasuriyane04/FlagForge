from __future__ import annotations

from pathlib import Path


def elf_summary(path: Path) -> dict:
    """Parse an ELF with pyelftools: arch, symbols, interesting sections."""
    try:
        from elftools.elf.elffile import ELFFile
        from elftools.elf.sections import SymbolTableSection
    except ImportError:
        return {"error": "pyelftools not installed"}
    info: dict = {"symbols": [], "sections": [], "rodata_strings": []}
    try:
        with open(path, "rb") as fh:
            elf = ELFFile(fh)
            info["arch"] = elf.get_machine_arch()
            info["bits"] = elf.elfclass
            info["type"] = elf.header["e_type"]
            for sec in elf.iter_sections():
                info["sections"].append(sec.name)
                if sec.name in (".rodata", ".data"):
                    data = sec.data()
                    info["rodata_strings"].extend(_ascii_strings(data))
                if isinstance(sec, SymbolTableSection):
                    for sym in sec.iter_symbols():
                        if sym.name:
                            info["symbols"].append(sym.name)
    except Exception as exc:  # malformed binaries happen
        info["error"] = str(exc)
    info["symbols"] = info["symbols"][:300]
    info["rodata_strings"] = info["rodata_strings"][:500]
    return info


def pe_summary(path: Path) -> dict:
    try:
        import pefile
    except ImportError:
        return {"error": "pefile not installed"}
    info: dict = {"imports": [], "exports": [], "sections": []}
    try:
        pe = pefile.PE(str(path), fast_load=True)
        pe.parse_data_directories()
        info["machine"] = hex(pe.FILE_HEADER.Machine)
        for sec in pe.sections:
            info["sections"].append(sec.Name.rstrip(b"\x00").decode("ascii", "replace"))
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode("ascii", "replace")
                for imp in entry.imports:
                    if imp.name:
                        info["imports"].append(f"{dll}:{imp.name.decode('ascii','replace')}")
    except Exception as exc:
        info["error"] = str(exc)
    info["imports"] = info["imports"][:300]
    return info


def _ascii_strings(data: bytes, min_len: int = 4) -> list[str]:
    out, cur = [], bytearray()
    for b in data:
        if 32 <= b < 127:
            cur.append(b)
        else:
            if len(cur) >= min_len:
                out.append(cur.decode("ascii", "replace"))
            cur.clear()
    if len(cur) >= min_len:
        out.append(cur.decode("ascii", "replace"))
    return out
