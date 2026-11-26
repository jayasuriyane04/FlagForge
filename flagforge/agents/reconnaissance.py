from __future__ import annotations

import re

from ..models import Category, Challenge, ReconFinding, ReconReport
from ..analysis import scan_embedded
from ..utils.bytes_util import shannon_entropy, extract_strings, printable_ratio
from ..utils.logging import get_logger

log = get_logger("agent.recon")

# category hints keyed by file kind
_KIND_CATEGORIES = {
    "elf": [Category.REVERSE, Category.PWN],
    "pe": [Category.REVERSE],
    "png": [Category.STEGANOGRAPHY, Category.FORENSICS],
    "bmp": [Category.STEGANOGRAPHY, Category.FORENSICS],
    "jpeg": [Category.STEGANOGRAPHY, Category.FORENSICS],
    "gif": [Category.STEGANOGRAPHY],
    "wav": [Category.STEGANOGRAPHY, Category.FORENSICS],
    "ogg": [Category.STEGANOGRAPHY],
    "zip": [Category.FORENSICS],
    "gzip": [Category.FORENSICS],
    "tar": [Category.FORENSICS],
    "7z": [Category.FORENSICS],
    "pcap": [Category.FORENSICS],
    "pcapng": [Category.FORENSICS],
    "pdf": [Category.FORENSICS],
    "sqlite": [Category.FORENSICS],
}

_B64_LONG = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")
_HEX_LONG = re.compile(r"\b[0-9a-fA-F]{16,}\b")
_HASH_LEN = {32, 40, 56, 64, 96, 128}


class ReconnaissanceAgent:
    """Inspect every artifact and produce an intelligence report."""

    def run(self, challenge: Challenge) -> ReconReport:
        report = ReconReport()

        if challenge.description:
            self._recon_description(challenge.description, report)

        for art in challenge.files:
            data = art.read_bytes(8_000_000)
            name = art.name

            # magic / type
            report.add(ReconFinding(name, "magic", f"{art.file_type} ({art.kind})",
                                    weight=0.4, categories=_KIND_CATEGORIES.get(art.kind, [])))

            # entropy
            ent = shannon_entropy(data[:1_000_000])
            report.entropy_by_artifact[name] = round(ent, 3)
            if ent > 7.5 and art.kind in ("unknown", "text"):
                report.add(ReconFinding(name, "entropy", f"high entropy {ent:.2f} bits/byte "
                                        "(compressed/encrypted?)", weight=0.3,
                                        categories=[Category.CRYPTO, Category.FORENSICS]))

            # strings
            strings = extract_strings(data, min_len=4, limit=5000)
            report.strings_by_artifact[name] = strings
            report.add(ReconFinding(name, "strings", f"{len(strings)} printable string(s) extracted",
                                    weight=0.1))

            # embedded files
            embedded = scan_embedded(data)
            if embedded:
                kinds = ", ".join(sorted({k for _, k, _ in embedded}))
                report.embedded_signatures.extend(f"{name}:{k}@0x{o:x}" for o, k, _ in embedded[:10])
                report.add(ReconFinding(name, "embedded", f"embedded file signatures: {kinds}",
                                        weight=0.4, categories=[Category.FORENSICS, Category.STEGANOGRAPHY]))

            # encodings / crypto hints inside strings
            self._recon_strings(name, strings, report)

            # printable-only unknown file => likely crypto text
            if art.kind in ("text", "unknown") and printable_ratio(data) > 0.95 and strings:
                report.add(ReconFinding(name, "pattern", "mostly-printable text (cipher/encoding?)",
                                        weight=0.2, categories=[Category.CRYPTO, Category.MISC]))

        return report

    def _recon_description(self, desc: str, report: ReconReport) -> None:
        d = desc.lower()
        mapping = {
            Category.CRYPTO: ("cipher", "encode", "decrypt", "rsa", "xor", "base64", "caesar", "vigenere"),
            Category.HASHING: ("hash", "md5", "sha", "crack", "ntlm", "bcrypt"),
            Category.REVERSE: ("binary", "elf", "reverse", "decompile", "disassemble"),
            Category.STEGANOGRAPHY: ("steg", "hidden", "lsb", "image", "spectrogram"),
            Category.FORENSICS: ("pcap", "memory dump", "forensic", "metadata", "carve"),
            Category.WEB: ("http", "web", "sql injection", "cookie", "endpoint", "url"),
            Category.PWN: ("overflow", "pwn", "rop", "format string", "shellcode", "exploit"),
        }
        for cat, words in mapping.items():
            hits = [w for w in words if w in d]
            if hits:
                report.add(ReconFinding("description", "pattern",
                                        f"description mentions: {', '.join(hits)}",
                                        weight=0.5, categories=[cat]))

    def _recon_strings(self, name: str, strings: list[str], report: ReconReport) -> None:
        joined = "\n".join(strings)

        # Hash-length hex tokens are a strong hashing signal. Detect first so a
        # bare hash is not misread as base64 (hex ⊂ the base64 charset).
        hash_token = False
        for m in _HEX_LONG.finditer(joined):
            if len(m.group()) in _HASH_LEN:
                report.add(ReconFinding(name, "pattern", f"possible hash ({len(m.group())} hex chars)",
                                        weight=0.6, categories=[Category.HASHING]))
                hash_token = True
                break

        # base64 hint only if there is a long token that is NOT pure hex.
        for tok in _B64_LONG.findall(joined):
            if not all(c in "0123456789abcdefABCDEF" for c in tok):
                report.add(ReconFinding(name, "encoding", "long base64-like string(s) present",
                                        weight=0.35, categories=[Category.CRYPTO]))
                break

        if _HEX_LONG.search(joined) and not hash_token:
            report.add(ReconFinding(name, "encoding", "long hex string(s) present",
                                    weight=0.2, categories=[Category.CRYPTO]))
