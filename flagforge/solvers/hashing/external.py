"""Integration with John the Ripper and Hashcat (used only when installed).

These functions build commands with argv lists (no shell), run them with a
timeout, and parse their output. Parsers are pure and unit-tested so the logic
is verified even on machines without the tools installed.
"""
from __future__ import annotations

import re
import tempfile
from pathlib import Path

from ...tools.runner import run_command

# Hashcat -m mode numbers for formats we may encounter.
HASHCAT_MODES = {
    "md5": 0, "sha1": 100, "sha256": 1400, "sha512": 1700,
    "ntlm": 1000, "md5crypt": 500, "sha256crypt": 7400, "sha512crypt": 1800,
    "bcrypt": 3200, "apache-md5": 1600,
}

# John --format names.
JOHN_FORMATS = {
    "md5": "raw-md5", "sha1": "raw-sha1", "sha256": "raw-sha256",
    "sha512": "raw-sha512", "ntlm": "nt", "bcrypt": "bcrypt",
    "md5crypt": "md5crypt", "sha256crypt": "sha256crypt",
    "sha512crypt": "sha512crypt",
}


def parse_john_show(output: str) -> dict[str, str]:
    """Parse `john --show` output: lines of 'hash:plaintext:...' or
    'user:plaintext:...'. Returns {left: plaintext}."""
    cracked: dict[str, str] = {}
    for line in output.splitlines():
        line = line.rstrip("\n")
        if not line or line.startswith(("Warning", "Loaded", "No password")):
            continue
        # Summary line like "1 password hash cracked, 0 left"
        if re.match(r"^\d+\s+password", line):
            continue
        parts = line.split(":")
        if len(parts) >= 2 and parts[1]:
            cracked[parts[0]] = parts[1]
    return cracked


def parse_hashcat_potfile(output: str) -> dict[str, str]:
    """Parse `hashcat --show` output lines of 'hash:plaintext'."""
    cracked: dict[str, str] = {}
    for line in output.splitlines():
        line = line.rstrip("\n")
        if not line or ":" not in line:
            continue
        h, _, pt = line.rpartition(":")
        if h and pt:
            cracked[h] = pt
    return cracked


def run_john(exe: str, hashes: list[str], algo: str,
             wordlists: list[str], timeout: int) -> dict[str, str]:
    fmt = JOHN_FORMATS.get(algo)
    with tempfile.TemporaryDirectory() as td:
        hfile = Path(td) / "hashes.txt"
        hfile.write_text("\n".join(hashes), encoding="utf-8")
        argv = [exe]
        if fmt:
            argv.append(f"--format={fmt}")
        if wordlists:
            argv.append(f"--wordlist={wordlists[0]}")
        argv.append(str(hfile))
        run_command(argv, timeout=timeout)
        show = run_command([exe, "--show"] + ([f"--format={fmt}"] if fmt else []) + [str(hfile)],
                           timeout=30)
        return parse_john_show(show.stdout)


def run_hashcat(exe: str, hashes: list[str], algo: str,
                wordlists: list[str], timeout: int) -> dict[str, str]:
    mode = HASHCAT_MODES.get(algo)
    if mode is None or not wordlists:
        return {}
    with tempfile.TemporaryDirectory() as td:
        hfile = Path(td) / "hashes.txt"
        hfile.write_text("\n".join(hashes), encoding="utf-8")
        argv = [exe, "-m", str(mode), "-a", "0", "--quiet",
                str(hfile), wordlists[0]]
        run_command(argv, timeout=timeout)
        show = run_command([exe, "-m", str(mode), "--show", str(hfile)], timeout=30)
        return parse_hashcat_potfile(show.stdout)
