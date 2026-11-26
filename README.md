# FlagForge 🏴‍☠️🔨

**An autonomous, tool-driven CTF-solving framework.**

FlagForge investigates a Capture-The-Flag challenge, classifies it, plans a
strategy, executes **real** analysis tools and deterministic solvers, adapts
based on results, and verifies any flag it finds against actual evidence.

It is built on one firm principle:

> **Deterministic Python does the real work. Tools are optional accelerators.
> The LLM is an optional strategist. Flags are never fabricated.**

FlagForge solves simple crypto/encoding/hashing/forensics/stego challenges with
**zero API calls and zero external tools installed**.

---

## Why it's not just an "LLM that suggests commands"

- Every decoding, cipher, XOR, hash and parsing operation is a concrete,
  tested Python implementation — not a prompt.
- The **Execution Agent** runs real subprocesses / solvers and captures real
  stdout/stderr/exit codes.
- The **Verification Agent** only blesses a flag backed by evidence:
  a cryptographic hash match, a user-supplied oracle, a user flag-format match,
  or a known CTF wrapper with a clean body. Coincidental `word{...}` strings in
  ciphertext or brute-force garbage are kept as *unverified candidates*, never
  reported as solved.

---

## Install

```bash
# from the project root
python -m venv .venv
.venv/Scripts/activate          # Windows
# source .venv/bin/activate     # Linux/macOS
pip install -r requirements.txt
# optional: install the `flagforge` command
pip install -e .
```

Python 3.10+ required. Core deps: `typer`, `rich`, `requests`, `pycryptodome`,
`pyelftools`, `pefile`. Optional extras add more power:
`pip install flagforge[all]` (Pillow stego + pyzipper encrypted ZIPs),
`flagforge[pwn]` (pwntools checksec/ROP), `flagforge[memory]` (Volatility 3).

You can always run it without installing:

```bash
python -m flagforge <command>
```

### Or run it in Docker

```bash
docker build -t flagforge:latest .
docker run --rm -v "$PWD/challenges:/work" flagforge:latest solve /work/xor/cipher.hex
```

---

## Usage

```bash
# Solve a file, directory, or archive
flagforge solve ./challenge.zip
flagforge solve ./challenge.bin
flagforge solve ./crypto.txt --flag-format "flag{...}"

# Natural-language challenge
flagforge solve --description "Find the hidden password in this ELF binary"

# Give the solver an oracle (sha256 of the real flag) for guaranteed verification
flagforge solve ./c.txt --verify-sha256 <hash>

# Inspect without solving
flagforge analyze ./challenge.bin

# Tool availability + install hints + sandbox status
flagforge tools

# View / edit configuration
flagforge config
flagforge config --set max_steps=40 --set llm_enabled=true

# Review a past run
flagforge sessions
flagforge report <session-id>
```

Exit code is `0` when a verified flag was found, `1` otherwise.

### Try it now

```bash
python challenges/generate.py      # create the 14 local test challenges
python -m eval.benchmark           # run the whole suite and print metrics (100%)
flagforge solve ./challenges/xor/cipher.hex
```

The bundled suite covers crypto (base64/Caesar/XOR/Vigenère×2), hashing,
forensics (zip/PNG-text/pcap/gzip), stego (LSB/WAV/append) and reverse (ELF).
See [WALKTHROUGHS.md](WALKTHROUGHS.md) for annotated solves. Run `pytest` for
the unit + integration suite (70+ tests).

---

## How it works — the autonomous loop

```
ingest ─▶ recon ─▶ classify ─▶ plan ─┐
                                      ▼
            ┌───────── execute a solver step
            │               │
            │               ▼
            │           verify candidates ──▶ verified flag? ─▶ DONE
            │               │ no
            │               ▼
            └──── adapt (new extracted files → re-recon, enqueue) 
                            │
                until verified flag, step budget, or no more steps
```

Budgets, per-command timeouts, loop detection (no repeating a step), retry
limits and graceful failure handling are all enforced. Every chosen step
records *why* it was selected.

When the initial plan is exhausted without a verified flag, the planner
**replans** — re-ranking the remaining solvers by their current applicability
(which rises as discoveries accumulate). If an LLM is enabled it acts as a
**strategist**, picking the next solver — but its choice is validated against
the known solver set, so it can only ever select a vetted solver, never run an
arbitrary command. The full reasoning timeline is saved and viewable with
`flagforge report <id> --timeline`.

---

## Categories & solvers

| Category | Deterministic (built-in) | Optional external tools |
|---|---|---|
| Cryptography | base16/32/58/64/64url/85, hex, binary, URL (layered); Caesar/ROT13/**ROT47**/Atbash/rail-fence; **Vigenère auto key-recovery** (IoC + frequency) & wordlist; **affine**; **Morse/A1Z26**; single & repeating XOR, crib attacks; RSA weak-params (small factor, Fermat, low-exp root, **common modulus**, **Wiener**); **JWT** decode (alg=none) | — |
| Hash cracking | hash id (incl. bcrypt/argon2/phpass/django) + hashlib dictionary with **leet/reversal/suffix rules**, wordlist auto-detect | **John, Hashcat** (bcrypt/\*crypt/NTLM) |
| Forensics | recursive zip/gz/bz2/tar extraction, **password-ZIP cracking**, embedded-file carving, **pcap payloads**, **PNG tEXt/zTXt/iTXt**, **PDF streams**, **memory-dump strings** | ExifTool, Binwalk, TShark, **Volatility 3** |
| Steganography | PNG/BMP LSB (RGB/R/G/B × bit order), **WAV sample LSB**, **trailing data after image EOF** | zsteg, steghide |
| Reverse | ELF (pyelftools) + PE (pefile) static analysis, strings, symbols, **comparison/credential & dangerous-call detection** | radare2, objdump |
| Binary exploitation | static triage: PIE/canary/risky-calls; **pwntools checksec + ROP gadgets**; **sandboxed dynamic run** | **pwntools**, checksec (+ sandbox) |
| Web | inspect **authorized** targets: body/headers/cookies/comments, **endpoint discovery + robots.txt**, **JWT** in cookies | — |
| Misc | always-on plain-sight flag scan | — |

Missing external tools are detected at startup and simply routed around.

---

## LLM integration (optional)

Provider-independent, OpenAI-compatible. Works with local models (Ollama,
vLLM, LM Studio) or hosted APIs. Disabled by default.

```bash
export FLAGFORGE_LLM=true
export FLAGFORGE_LLM_BASE_URL=http://localhost:11434/v1   # Ollama
export FLAGFORGE_LLM_MODEL=qwen2.5
# or OPENAI_BASE_URL / OPENAI_API_KEY
flagforge solve ./challenge --llm
```

The LLM assists classification/strategy only; it never has shell access and
cannot override strong structural evidence. Call/token budgets are enforced.

---

## Security & sandboxing

- External commands run with `shell=False` (argv lists) — **no command
  injection**, with hard timeouts.
- Untrusted binaries are meant to run inside Docker:
  `--network none --cap-drop ALL --security-opt no-new-privileges --read-only`
  plus memory/CPU/pids limits and only the challenge dir mounted. Never
  `--privileged`.
- If the Docker daemon is down, untrusted-binary execution is **refused**;
  deterministic solvers keep working. Build the image with
  `docker build -t flagforge/sandbox:latest -f sandbox/Dockerfile .`
- Web solving touches **only** loopback/`.local` targets, or a target you
  explicitly authorize (`--hint '[authorized]'` or `authorized=true`).

FlagForge is for authorized CTF practice, education and security research.

---

## Project layout

See [ARCHITECTURE.md](ARCHITECTURE.md). Run tests with `pytest`.
