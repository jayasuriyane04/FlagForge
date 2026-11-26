"""Generate a suite of local, authorized CTF test challenges.

Run:  python challenges/generate.py
Each challenge lives in challenges/<name>/ with a meta.json describing the
expected flag, category, difficulty and intended strategy. meta.json is used
ONLY by the evaluation harness for scoring — it is never read by the solver.
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import json
import struct
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _write_json(path: Path, obj: dict) -> None:
    # Always LF so the repo (configured LF via .gitattributes) stays clean.
    path.write_text(json.dumps(obj, indent=2), encoding="utf-8", newline="\n")


def write(name: str, meta: dict, files: dict[str, bytes]) -> None:
    d = ROOT / name
    d.mkdir(parents=True, exist_ok=True)
    for fname, data in files.items():
        (d / fname).write_bytes(data)
    meta["files"] = list(files.keys())
    _write_json(d / "meta.json", meta)
    print(f"  generated {name}/  ({meta['category']})")


def caesar_encrypt(text: str, shift: int) -> str:
    out = []
    for c in text:
        if c.isupper():
            out.append(chr((ord(c) - 65 + shift) % 26 + 65))
        elif c.islower():
            out.append(chr((ord(c) - 97 + shift) % 26 + 97))
        else:
            out.append(c)
    return "".join(out)


def vigenere_encrypt(text: str, key: str) -> str:
    out, ki = [], 0
    key = key.lower()
    for c in text:
        if c.isalpha():
            shift = ord(key[ki % len(key)]) - 97
            base = 65 if c.isupper() else 97
            out.append(chr((ord(c) - base + shift) % 26 + base))
            ki += 1
        else:
            out.append(c)
    return "".join(out)


def make_lsb_png(message: bytes, path: Path, size: int = 96) -> None:
    from PIL import Image
    img = Image.new("RGB", (size, size), (120, 120, 120))
    px = img.load()
    bits = []
    for byte in message:
        for i in range(8):
            bits.append((byte >> (7 - i)) & 1)   # msb-first, matches extractor
    idx = 0
    for y in range(size):
        for x in range(size):
            r, g, b = px[x, y]
            for ci, val in enumerate((r, g, b)):
                if idx < len(bits):
                    val = (val & ~1) | bits[idx]
                    idx += 1
                if ci == 0:
                    r = val
                elif ci == 1:
                    g = val
                else:
                    b = val
            px[x, y] = (r, g, b)
    img.save(path)


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58encode(data: bytes) -> str:
    num = int.from_bytes(data, "big")
    s = ""
    while num > 0:
        num, rem = divmod(num, 58)
        s = _B58[rem] + s
    pad = 0
    for b in data:
        if b == 0:
            pad += 1
        else:
            break
    return "1" * pad + s


def rot47_encode(text: str) -> str:
    out = []
    for c in text:
        o = ord(c)
        out.append(chr(33 + (o - 33 + 47) % 94) if 33 <= o <= 126 else c)
    return "".join(out)


def make_minimal_elf(rodata: bytes) -> bytes:
    """Build a tiny but valid 64-bit ELF with a .rodata section containing
    `rodata`. Enough for pyelftools to parse sections and for `strings`/solvers
    to recover embedded data — no compiler needed."""
    shstr = b"\x00.rodata\x00.shstrtab\x00"
    name_rodata = 1          # offset of ".rodata" in shstr
    name_shstr = 9           # offset of ".shstrtab"
    eh_size = 64
    rodata_off = eh_size
    shstr_off = rodata_off + len(rodata)
    shoff = shstr_off + len(shstr)

    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    elf_header = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        2,        # e_type = ET_EXEC
        0x3e,     # e_machine = x86-64
        1,        # e_version
        0,        # e_entry
        0,        # e_phoff
        shoff,    # e_shoff
        0,        # e_flags
        eh_size,  # e_ehsize
        0, 0,     # e_phentsize, e_phnum
        64,       # e_shentsize
        3,        # e_shnum
        2,        # e_shstrndx
    )

    def sh(name, stype, flags, offset, size, align):
        return struct.pack("<IIQQQQIIQQ", name, stype, flags, 0, offset, size, 0, 0, align, 0)

    sh_null = sh(0, 0, 0, 0, 0, 0)
    sh_rodata = sh(name_rodata, 1, 0x2, rodata_off, len(rodata), 1)   # PROGBITS, ALLOC
    sh_shstr = sh(name_shstr, 3, 0, shstr_off, len(shstr), 1)         # STRTAB
    return elf_header + rodata + shstr + sh_null + sh_rodata + sh_shstr


def make_wav_lsb(message: bytes, path: Path, nsamples: int = 30000) -> None:
    """Write a 16-bit mono WAV whose sample LSBs encode `message` (msb-first)."""
    import wave
    bits = [(b >> (7 - i)) & 1 for b in message for i in range(8)]
    samples = [0] * nsamples
    for idx, bit in enumerate(bits):
        if idx < nsamples:
            samples[idx] = (samples[idx] & ~1) | bit
    with wave.open(str(path), "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(44100)
        w.writeframes(b"".join(struct.pack("<h", s) for s in samples))


def main() -> None:
    print("Generating challenges in", ROOT)

    # 1. Base64
    flag = "flag{base64_is_only_encoding}"
    write("base64", {"category": "crypto", "difficulty": "easy", "expected_flag": flag,
                     "strategy": "recognise + decode base64"},
          {"message.txt": base64.b64encode(flag.encode())})

    # 2. Caesar
    flag = "flag{et_tu_brute_shift_three}"
    write("caesar", {"category": "crypto", "difficulty": "easy", "expected_flag": flag,
                     "strategy": "brute-force 25 Caesar shifts, score English"},
          {"cipher.txt": caesar_encrypt(flag, 3).encode()})

    # 3. Single-byte XOR (hex encoded)
    flag = "flag{xor_single_byte_key_0x42}"
    xored = bytes(b ^ 0x42 for b in flag.encode())
    write("xor", {"category": "crypto", "difficulty": "easy", "expected_flag": flag,
                  "strategy": "hex-decode then brute single-byte XOR"},
          {"cipher.hex": xored.hex().encode()})

    # 4. Vigenere
    flag = "flag{vigenere_classic_polyalpha}"
    write("vigenere", {"category": "crypto", "difficulty": "medium", "expected_flag": flag,
                       "strategy": "try common keys (key=key)"},
          {"cipher.txt": vigenere_encrypt(flag, "key").encode()})

    # 4b. ROT47
    flag = "flag{rot47_printable_rotation}"
    write("rot47", {"category": "crypto", "difficulty": "easy", "expected_flag": flag,
                    "strategy": "apply ROT47 over printable ASCII"},
          {"cipher.txt": rot47_encode(flag).encode()})

    # 4c. Base58 (Bitcoin alphabet)
    flag = "flag{base58_satoshi_alphabet}"
    write("base58", {"category": "crypto", "difficulty": "medium", "expected_flag": flag,
                     "strategy": "recognise + decode base58"},
          {"cipher.txt": b58encode(flag.encode()).encode()})

    # 5. Hash cracking (md5 of a wordlist word)
    secret = "password123"
    write("md5crack", {"category": "hashing", "difficulty": "easy", "expected_flag": secret,
                       "flag_format": None,
                       "strategy": "identify md5, dictionary attack"},
          {"hash.txt": hashlib.md5(secret.encode()).hexdigest().encode()})

    # 6. Steganography (LSB hidden payload in a PNG)
    flag = "flag{lsb_hidden_in_pixels}"
    png_path = ROOT / "stego" / "image.png"
    png_path.parent.mkdir(parents=True, exist_ok=True)
    make_lsb_png(flag.encode() + b"\x00", png_path)
    (ROOT / "stego" / "meta.json").write_text(json.dumps(
        {"category": "steganography", "difficulty": "medium", "expected_flag": flag,
         "strategy": "extract RGB LSB plane, msb-first", "files": ["image.png"]}, indent=2),
        encoding="utf-8")
    print("  generated stego/  (steganography)")

    # 7b. Vigenere with an UNCOMMON key (only auto key-recovery cracks it)
    flag = "flag{index_of_coincidence_breaks_vigenere}"
    plain = ("the quick brown fox jumps over the lazy dog while the cryptographer "
             "studies classical ciphers and their many weaknesses the secret is "
             f"{flag} please keep this knowledge to yourself and practice often "
             "so that frequency analysis becomes second nature to you over time")
    write("vigenere_auto", {"category": "crypto", "difficulty": "hard", "expected_flag": flag,
                            "strategy": "index-of-coincidence key length + frequency analysis"},
          {"cipher.txt": vigenere_encrypt(plain, "lemon").encode()})

    # 8. Forensics (flag hidden inside a zipped file)
    flag = "flag{archives_hide_things}"
    zpath = ROOT / "forensics" / "evidence.zip"
    zpath.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("notes/readme.txt", "nothing to see here\n")
        zf.writestr("notes/.secret", f"the flag is {flag}\n")
    (ROOT / "forensics" / "meta.json").write_text(json.dumps(
        {"category": "forensics", "difficulty": "easy", "expected_flag": flag,
         "strategy": "extract archive, scan contents", "files": ["evidence.zip"]}, indent=2),
        encoding="utf-8")
    print("  generated forensics/  (forensics)")

    # 9. Forensics — flag in a PNG tEXt chunk
    flag = "flag{metadata_text_chunk}"
    from PIL import Image
    from PIL.PngImagePlugin import PngInfo
    d = ROOT / "forensics_png"; d.mkdir(parents=True, exist_ok=True)
    meta = PngInfo(); meta.add_text("comment", f"here is the flag: {flag}")
    Image.new("RGB", (16, 16), (10, 20, 30)).save(d / "meta.png", pnginfo=meta)
    (d / "meta.json").write_text(json.dumps(
        {"category": "forensics", "difficulty": "easy", "expected_flag": flag,
         "strategy": "parse PNG tEXt chunks", "files": ["meta.png"]}, indent=2), encoding="utf-8")
    print("  generated forensics_png/  (forensics)")

    # 10. Forensics — flag in a pcap packet payload
    flag = "flag{packets_carry_secrets}"
    d = ROOT / "forensics_pcap"; d.mkdir(parents=True, exist_ok=True)
    payload = f"GET /{flag} HTTP/1.1\r\nHost: ctf.local\r\n\r\n".encode()
    gh = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    rec = struct.pack("<IIII", 0, 0, len(payload), len(payload)) + payload
    (d / "capture.pcap").write_bytes(gh + rec)
    (d / "meta.json").write_text(json.dumps(
        {"category": "forensics", "difficulty": "medium", "expected_flag": flag,
         "strategy": "read pcap packet payloads", "files": ["capture.pcap"]}, indent=2), encoding="utf-8")
    print("  generated forensics_pcap/  (forensics)")

    # 11. Forensics — flag in a gzip-compressed file
    flag = "flag{gzip_squeezed_me}"
    d = ROOT / "forensics_gzip"; d.mkdir(parents=True, exist_ok=True)
    (d / "data.gz").write_bytes(gzip.compress(f"secret notes\n{flag}\n".encode()))
    (d / "meta.json").write_text(json.dumps(
        {"category": "forensics", "difficulty": "easy", "expected_flag": flag,
         "strategy": "decompress gzip, scan", "files": ["data.gz"]}, indent=2), encoding="utf-8")
    print("  generated forensics_gzip/  (forensics)")

    # 11b. JWT with alg=none, flag in the payload
    flag = "flag{jwt_none_alg_is_dangerous}"

    def _b64url(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    header = _b64url(b'{"alg":"none","typ":"JWT"}')
    payload = _b64url(f'{{"user":"admin","flag":"{flag}"}}'.encode())
    token = f"{header}.{payload}."
    write("jwt", {"category": "web", "difficulty": "easy", "expected_flag": flag,
                  "strategy": "base64url-decode the JWT payload (alg=none)"},
          {"token.txt": token.encode()})

    # 11c. Password-protected ZIP (needs pyzipper to build + crack AES)
    try:
        import pyzipper
        flag = "flag{zipcrypto_wordlist_win}"
        d = ROOT / "zipcrack"; d.mkdir(parents=True, exist_ok=True)
        with pyzipper.AESZipFile(d / "locked.zip", "w",
                                 compression=pyzipper.ZIP_DEFLATED,
                                 encryption=pyzipper.WZ_AES) as zf:
            zf.setpassword(b"secret")       # 'secret' is in the built-in wordlist
            zf.writestr("flag.txt", flag)
        _write_json(d / "meta.json",
                    {"category": "forensics", "difficulty": "medium", "expected_flag": flag,
                     "strategy": "dictionary-crack the ZIP password, extract, scan",
                     "files": ["locked.zip"]})
        print("  generated zipcrack/  (forensics)")
    except ImportError:
        print("  skipped zipcrack/  (install pyzipper to generate it)")

    # 12. Reverse — flag stored in an ELF .rodata section
    flag = "flag{strings_in_rodata}"
    d = ROOT / "reverse_elf"; d.mkdir(parents=True, exist_ok=True)
    rodata = b"Enter the password: \x00" + flag.encode() + b"\x00Access granted!\x00"
    (d / "checker").write_bytes(make_minimal_elf(rodata))
    (d / "meta.json").write_text(json.dumps(
        {"category": "reverse", "difficulty": "medium", "expected_flag": flag,
         "strategy": "parse ELF .rodata section / strings", "files": ["checker"]}, indent=2),
        encoding="utf-8")
    print("  generated reverse_elf/  (reverse)")

    # 13. Steganography — LSB-encoded flag in a WAV file
    flag = "flag{audio_lsb_whispers}"
    d = ROOT / "stego_wav"; d.mkdir(parents=True, exist_ok=True)
    make_wav_lsb(flag.encode() + b"\x00", d / "sound.wav")
    (d / "meta.json").write_text(json.dumps(
        {"category": "steganography", "difficulty": "medium", "expected_flag": flag,
         "strategy": "extract LSB of WAV samples", "files": ["sound.wav"]}, indent=2), encoding="utf-8")
    print("  generated stego_wav/  (steganography)")

    # 14. Steganography — flag appended after a PNG's IEND
    flag = "flag{data_after_the_image}"
    d = ROOT / "stego_append"; d.mkdir(parents=True, exist_ok=True)
    png_bytes = (d / "_tmp.png")
    Image.new("RGB", (16, 16), (200, 50, 50)).save(png_bytes)
    appended = png_bytes.read_bytes() + f"\n{flag}\n".encode()
    png_bytes.unlink()
    (d / "picture.png").write_bytes(appended)
    (d / "meta.json").write_text(json.dumps(
        {"category": "steganography", "difficulty": "easy", "expected_flag": flag,
         "strategy": "read bytes appended after the PNG IEND chunk", "files": ["picture.png"]},
        indent=2), encoding="utf-8")
    print("  generated stego_append/  (steganography)")

    # Normalize every meta.json to LF so the repo stays clean on Windows.
    for mp in ROOT.glob("*/meta.json"):
        mp.write_text(mp.read_text(encoding="utf-8"), encoding="utf-8", newline="\n")

    print("Done.")


if __name__ == "__main__":
    main()
