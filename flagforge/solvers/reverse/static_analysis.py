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


# Functions that imply the binary compares input against a stored value.
_CMP_FUNCS = {"strcmp", "strncmp", "memcmp", "strcasecmp", "strncasecmp", "strstr"}
# Functions that are interesting for exploitation / command execution.
_DANGER_FUNCS = {"system", "execve", "execl", "popen", "gets", "strcpy", "sprintf", "scanf"}


def analyze_binary(info: dict) -> dict:
    """Derive behavioural hints from a parsed ELF/PE summary. Pure function so
    it is fully unit-testable without a real binary."""
    syms = {s.split(":")[-1] for s in info.get("symbols", [])}
    syms |= {s.split(":")[-1] for s in info.get("imports", [])}
    rodata = info.get("rodata_strings", [])
    # Short, space-free rodata strings are plausible passwords / hardcoded values.
    candidates = [s for s in rodata if 4 <= len(s) <= 64 and " " not in s]
    return {
        "comparisons": sorted(_CMP_FUNCS & syms),
        "dangerous": sorted(_DANGER_FUNCS & syms),
        "hardcoded_candidates": candidates[:25],
        "compares_input": bool(_CMP_FUNCS & syms),
    }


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
