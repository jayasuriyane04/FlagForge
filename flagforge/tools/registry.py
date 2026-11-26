from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from functools import lru_cache

from ..models.enums import Category

# Extra locations to probe on Windows where CTF tools are commonly installed
# outside PATH (Git-Bash, Python Scripts, common tool dirs).
_EXTRA_DIRS = [
    r"C:\Program Files\Git\usr\bin",
    r"C:\Program Files\Git\mingw64\bin",
    os.path.expandvars(r"%LOCALAPPDATA%\Programs"),
]


@dataclass
class ToolSpec:
    name: str
    description: str
    categories: list[Category]
    # The executable name probed on PATH. Blank => pure-Python capability.
    executable: str = ""
    install_hint: str = ""
    default_timeout: int = 60
    # Optional alternate executable names (e.g. r2 / radare2).
    aliases: list[str] = field(default_factory=list)

    # Populated by the registry at probe time.
    available: bool = False
    resolved_path: str | None = None

    @property
    def is_python(self) -> bool:
        return not self.executable


def _which(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for d in _EXTRA_DIRS:
        for ext in ("", ".exe", ".bat", ".cmd"):
            cand = os.path.join(d, name + ext)
            if os.path.isfile(cand):
                return cand
    return None


class ToolRegistry:
    """Central registry of tools FlagForge can use.

    Deterministic Python capabilities are always available; external tools are
    probed and used only when present (otherwise the agent routes around them).
    """

    def __init__(self, specs: list[ToolSpec]):
        self._specs = {s.name: s for s in specs}
        self.probe()

    def probe(self) -> None:
        for spec in self._specs.values():
            if spec.is_python:
                spec.available = True
                spec.resolved_path = "<python>"
                continue
            path = _which(spec.executable)
            if not path:
                for alias in spec.aliases:
                    path = _which(alias)
                    if path:
                        break
            spec.resolved_path = path
            spec.available = path is not None

    def get(self, name: str) -> ToolSpec | None:
        return self._specs.get(name)

    def all(self) -> list[ToolSpec]:
        return list(self._specs.values())

    def available(self) -> list[ToolSpec]:
        return [s for s in self._specs.values() if s.available]

    def missing(self) -> list[ToolSpec]:
        return [s for s in self._specs.values() if not s.available]

    def for_category(self, category: Category, only_available: bool = True) -> list[ToolSpec]:
        out = [s for s in self._specs.values() if category in s.categories]
        return [s for s in out if s.available] if only_available else out

    def is_available(self, name: str) -> bool:
        spec = self._specs.get(name)
        return bool(spec and spec.available)


def _specs() -> list[ToolSpec]:
    C = Category
    return [
        # --- pure-Python deterministic capabilities (always available) ---
        ToolSpec("strings", "Extract printable strings (built-in)", [C.FORENSICS, C.REVERSE, C.MISC]),
        ToolSpec("encodings", "Base16/32/64/85, hex, binary, URL decoders", [C.CRYPTO, C.MISC]),
        ToolSpec("classical-cipher", "Caesar/ROT/Vigenere/Atbash/rail-fence", [C.CRYPTO]),
        ToolSpec("xor", "Single/multi-byte XOR key recovery", [C.CRYPTO]),
        ToolSpec("hash-id", "Hash algorithm identification", [C.HASHING]),
        ToolSpec("hash-crack", "Dictionary attack via hashlib", [C.HASHING]),
        ToolSpec("rsa-tool", "RSA weak-parameter analysis (pycryptodome)", [C.CRYPTO]),
        ToolSpec("elf-info", "ELF parsing via pyelftools", [C.REVERSE, C.PWN]),
        ToolSpec("pe-info", "PE parsing via pefile", [C.REVERSE]),
        ToolSpec("lsb-stego", "PNG/BMP LSB extraction (Pillow)", [C.STEGANOGRAPHY]),
        ToolSpec("zip-tool", "Archive inspection/extraction (stdlib)", [C.FORENSICS, C.MISC]),
        ToolSpec("carver", "Embedded-file signature carving (built-in)", [C.FORENSICS, C.STEGANOGRAPHY]),
        # --- external accelerators (used only if present) ---
        ToolSpec("file", "Identify file type", [C.FORENSICS, C.MISC],
                 executable="file", install_hint="apt install file / already in Git-Bash"),
        ToolSpec("binwalk", "Firmware / embedded-file analysis", [C.FORENSICS, C.STEGANOGRAPHY],
                 executable="binwalk", install_hint="pip install binwalk / apt install binwalk"),
        ToolSpec("exiftool", "Media metadata extraction", [C.FORENSICS, C.STEGANOGRAPHY],
                 executable="exiftool", install_hint="https://exiftool.org / apt install libimage-exiftool-perl"),
        ToolSpec("radare2", "Disassembly / reverse engineering", [C.REVERSE, C.PWN],
                 executable="r2", aliases=["radare2"], install_hint="https://rada.re / apt install radare2"),
        ToolSpec("objdump", "Disassembly (binutils)", [C.REVERSE, C.PWN],
                 executable="objdump", install_hint="apt install binutils"),
        ToolSpec("checksec", "ELF security property inspection", [C.PWN],
                 executable="checksec", install_hint="apt install checksec / pip install pwntools"),
        ToolSpec("john", "John the Ripper hash cracking", [C.HASHING],
                 executable="john", install_hint="apt install john"),
        ToolSpec("hashcat", "GPU hash cracking", [C.HASHING],
                 executable="hashcat", install_hint="https://hashcat.net"),
        ToolSpec("tshark", "PCAP analysis (Wireshark CLI)", [C.FORENSICS],
                 executable="tshark", install_hint="apt install tshark"),
        ToolSpec("volatility", "Memory-dump forensics", [C.FORENSICS],
                 executable="vol", aliases=["volatility", "vol.py"], install_hint="pip install volatility3"),
        ToolSpec("steghide", "JPEG/WAV steganography", [C.STEGANOGRAPHY],
                 executable="steghide", install_hint="apt install steghide"),
        ToolSpec("zsteg", "PNG/BMP steganography", [C.STEGANOGRAPHY],
                 executable="zsteg", install_hint="gem install zsteg"),
    ]


@lru_cache(maxsize=1)
def default_registry() -> ToolRegistry:
    return ToolRegistry(_specs())
