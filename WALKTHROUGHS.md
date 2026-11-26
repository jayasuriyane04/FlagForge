# FlagForge — Example Walkthroughs

Annotated runs on the bundled challenges (`python challenges/generate.py`).
Each shows how the autonomous loop reasons — no solutions are hardcoded.

---

## 1. Layered encoding (crypto)

```bash
flagforge solve ./challenges/base64/message.txt
```

1. **Recon** reads the file: mostly-printable text, a long base64-like string.
2. **Classify** → Cryptography (base64 signal).
3. **Plan** → `crypto, misc, forensics`.
4. **Execute `crypto`**: the decode engine peels encodings (`base64 → text`) and
   finds `flag{...}`. The XOR crib attack independently confirms it.
5. **Verify**: known `flag{` prefix + clean body → **verified**. Loop stops.

Key idea: decoding is deterministic Python; the flag is proven, not guessed.

---

## 2. Unknown-key Vigenère (crypto, hard)

```bash
flagforge solve ./challenges/vigenere_auto/cipher.txt
```

The key is not a dictionary word, so the wordlist attack misses. `vigenere_auto`
estimates the key length by **index of coincidence**, solves each column by
**letter-frequency fit**, recovers the key, and decrypts. The decryption reads as
English, so the embedded `flag{...}` is accepted even though it doesn't dominate
its line (the "readable decryption" gate).

---

## 3. Recursive archive (forensics)

```bash
flagforge solve ./challenges/forensics/evidence.zip
```

Recon flags an embedded ZIP. The **forensics** solver extracts it (recursively,
with zip-bomb and path-traversal guards), scans the contents, and finds the flag
in a hidden `.secret` file. Had the archive been nested or gzip/bz2/tar, the same
extractor would have peeled every layer.

---

## 4. Hash cracking (hashing)

```bash
flagforge solve ./challenges/md5crack/hash.txt
```

Recon spots a 32-hex token → Hashing. The solver identifies it as md5/ntlm/md4,
runs a dictionary + rule attack (leet, reversal, suffixes) with `hashlib`, and
recovers the plaintext. The match is **cryptographic proof** (`md5(pt) == hash`),
so it's reported as verified. For bcrypt/\*crypt/NTLM it would shell out to John
or Hashcat if installed.

---

## 5. Audio steganography (stego)

```bash
flagforge solve ./challenges/stego_wav/sound.wav
```

The flag is spread across the **LSBs of the WAV samples**, so a plain byte scan
can't see it. The stego solver reads each sample's low-bit, reassembles the bytes
(MSB-first), extracts strings, and finds the flag.

---

## 6. Natural language + no file

```bash
flagforge solve --description "check the authorized local site at http://127.0.0.1:8000/"
```

With no file, recon works from the description → Web. The web solver (only
because the host is loopback / authorized) fetches the page, probes common
endpoints, reads `robots.txt`, follows a `Disallow:` path, and scans the response.

---

## When nothing is found

FlagForge never invents a flag. If no candidate is verified it reports the
unverified candidates (if any), the stop reason, and the full strategy — then
exits non-zero. Supply `--flag-format` or `--verify-sha256` to turn a plausible
candidate into a verified one.
