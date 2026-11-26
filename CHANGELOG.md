# Changelog

All notable changes to FlagForge are documented here. The project follows a
phase-based development plan; versions are pre-1.0 and may change rapidly.

## [0.1.0] — Phases 1–5

### Added
- **Autonomous agent pipeline**: reconnaissance → classification → planning →
  execution → verification → reporting, driven by an orchestrator loop with
  step/time/token budgets, loop detection, adaptive re-planning and a
  constrained optional LLM strategist.
- **Evidence-based verification**: oracle (sha256), carried crypto proof, strict
  user flag-format, or known CTF prefix + clean body; brute-force outputs must
  dominate a clean line or come from a readable decryption. No fabricated flags.
- **Crypto solver**: layered base16/32/64/85/hex/binary/decimal/URL decoding;
  Caesar/ROT/Atbash/rail-fence; Vigenère (wordlist + automatic IoC key recovery);
  affine; single/repeating XOR + crib attacks; RSA weak-parameter attacks.
- **Hashing solver**: format identification (incl. bcrypt/argon2/phpass/django),
  hashlib dictionary with leet/reversal/suffix rules, wordlist auto-detection,
  and John the Ripper / Hashcat integration with unit-tested parsers.
- **Forensics solver**: recursive zip/gz/bz2/tar extraction, embedded-file
  carving, pure-Python pcap payload reader, PNG tEXt/zTXt/iTXt chunks, PDF
  stream extraction; optional ExifTool/Binwalk/TShark.
- **Steganography solver**: image LSB (RGB/R/G/B × bit order), WAV sample LSB,
  trailing-data-after-EOF; optional zsteg/steghide.
- **Reverse solver**: ELF (pyelftools) + PE (pefile) static analysis with
  comparison/credential and dangerous-call detection; optional radare2/objdump.
- **Web solver**: authorized/loopback-only inspection with endpoint discovery
  and robots.txt following.
- **Pwn solver**: static checksec-style triage plus sandboxed dynamic execution.
- **Sandbox**: hardened Docker execution (`--network none`, `--cap-drop ALL`,
  `no-new-privileges`, `--read-only`, mem/cpu/pids limits; never privileged),
  degrading safely when the daemon is unavailable.
- **Tool registry** with runtime availability probing and a no-shell command
  runner (argv lists — no command injection).
- **CLI** (Typer + Rich): `solve`, `analyze`, `tools`, `config`, `report`
  (with `--timeline`), `sessions`, `version`.
- **Provider-independent optional LLM** (OpenAI-compatible; Ollama/vLLM/etc.).
- **Evaluation harness** with 14 local challenges and category/difficulty
  metrics; 70+ unit and integration tests; CI (ruff + pytest + benchmark) across
  Python 3.10–3.13.
