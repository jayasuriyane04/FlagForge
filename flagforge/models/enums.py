from __future__ import annotations

from enum import Enum


class Category(str, Enum):
    """CTF challenge categories FlagForge can classify and solve."""

    CRYPTO = "crypto"
    REVERSE = "reverse"
    HASHING = "hashing"
    FORENSICS = "forensics"
    STEGANOGRAPHY = "steganography"
    WEB = "web"
    PWN = "pwn"
    MISC = "misc"

    @property
    def label(self) -> str:
        return {
            Category.CRYPTO: "Cryptography",
            Category.REVERSE: "Reverse Engineering",
            Category.HASHING: "Hash Cracking",
            Category.FORENSICS: "Digital Forensics",
            Category.STEGANOGRAPHY: "Steganography",
            Category.WEB: "Web Exploitation",
            Category.PWN: "Binary Exploitation",
            Category.MISC: "Miscellaneous",
        }[self]

    def __str__(self) -> str:  # nicer for Rich / logs
        return self.label


class Stage(str, Enum):
    """Stages of the autonomous reasoning loop."""

    INGEST = "ingest"
    RECON = "recon"
    CLASSIFY = "classify"
    PLAN = "plan"
    EXECUTE = "execute"
    VERIFY = "verify"
    REPORT = "report"
    DONE = "done"

    def __str__(self) -> str:
        return self.value


class Confidence(float, Enum):
    """Coarse confidence levels for candidates and classifications."""

    NONE = 0.0
    LOW = 0.25
    MEDIUM = 0.5
    HIGH = 0.75
    CERTAIN = 1.0
