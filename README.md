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
`pyelftools`, `pefile`. `pillow` enables LSB steganography.

You can always run it without installing:

```bash
python -m flagforge <command>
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
python challenges/generate.py      # create the local test challenges
python -m eval.benchmark           # run the whole suite and print metrics
flagforge solve ./challenges/xor/cipher.hex
```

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

---

## Categories & solvers

| Category | Deterministic (built-in) | Optional external tools |
|---|---|---|
| Cryptography | base16/32/64/85, hex, binary, URL; Caesar/ROT/Atbash/Vigenère/rail-fence; single & repeating XOR, crib attacks; RSA weak-parameter attacks | — |
| Hash cracking | hash id + hashlib dictionary/rule attack | John, Hashcat |
| Forensics | zip/archive extraction, embedded-file carving, metadata | ExifTool, Binwalk, TShark, Volatility |
| Steganography | PNG/BMP LSB extraction (RGB/R/G/B × bit order) | zsteg, steghide |
| Reverse | ELF (pyelftools) + PE (pefile) static analysis, strings, symbols | radare2, objdump |
| Binary exploitation | static triage: PIE/canary/risky-calls (checksec-style) | checksec, pwntools (+ sandbox) |
| Web | inspect **authorized** targets: body/headers/cookies/comments | — |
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
