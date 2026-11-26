# How FlagForge Works

A plain-language tour of what happens when you run `flagforge solve <something>`.
For the formal module/class breakdown see [`ARCHITECTURE.md`](ARCHITECTURE.md);
for worked examples see [`WALKTHROUGHS.md`](WALKTHROUGHS.md). This file is the
"mental model" in between.

---

## 1. The one idea to hold onto

> **Deterministic Python does the real work. External tools are optional
> accelerators. The LLM is an optional strategist. Flags are never fabricated.**

Everything below is a consequence of that sentence:

- Every decode, cipher, XOR, hash and parser is **real, tested Python** — not a
  prompt asking a model to "pretend to decrypt this".
- If a tool like John, Hashcat, Volatility or `strings` is installed, FlagForge
  uses it. If it isn't, FlagForge falls back to a Python implementation or
  skips that step gracefully — it **never requires** them.
- The LLM (if you turn it on) only ever *suggests what to try next*. It cannot
  declare a flag solved.
- A candidate string is only reported as **the flag** when it is backed by
  evidence (see §5). A coincidental `word{...}` in brute-force garbage stays an
  *unverified candidate*.

---

## 2. The pipeline at a glance

One challenge flows through a fixed sequence of agents, coordinated by the
**Orchestrator** (`flagforge/agents/orchestrator.py`):

```
  input (file / dir / .zip / text description)
        │
        ▼
  [1] Reconnaissance  ── inspect artifacts: file types, entropy, strings, signatures
        │
        ▼
  [2] Classification  ── which CTF category? crypto / forensics / pwn / web / …
        │
        ▼
  [3] Planning        ── ordered list of solver steps, best-first
        │
        ▼
  [4] Execute ↺ Adapt ↺ Verify   ← the core loop (repeats until solved or budget spent)
        │
        ▼
  [5] Reporting       ── session record, candidates, reasoning timeline
```

Each stage is a separate agent class under `flagforge/agents/`:
`reconnaissance.py`, `classifier.py`, `planner.py`, `executor.py`,
`verifier.py`, `reporter.py`.

---

## 3. Walking through each stage

### [1] Reconnaissance — *"What am I even looking at?"*
`ReconnaissanceAgent` ingests whatever you point it at. A `.zip` is expanded,
a directory is walked, a lone file is wrapped, and a `--description` becomes a
text artifact. For each artifact it records file type / magic bytes, size,
entropy, embedded strings and known signatures (`flagforge/analysis/`). The
output is a `ReconReport` of findings.

### [2] Classification — *"What kind of challenge is this?"*
`ClassificationAgent` turns the recon findings into a ranked set of categories
(a `primary` plus `secondary` guesses) with a short rationale. This is
heuristic by default; if the LLM is enabled it can refine the ranking. The
category decides which solvers get prioritised next.

### [3] Planning — *"In what order should I try things?"*
`PlanningAgent` produces an ordered list of `PlannedStep`s — each naming a
solver and the reason it was chosen — sorted best-first for the classified
category. Nothing has run yet; this is just the strategy.

### [4] The core loop — *Execute → Verify → Adapt → (Replan)*
This is the heart of the system (`Orchestrator._loop`). It pulls steps off the
queue until a flag is verified or the **step budget** (`max_steps`, default 25)
is spent:

1. **Execute** the next step. `ExecutionAgent` runs the chosen solver — real
   subprocesses / solvers with captured stdout, stderr and exit codes. Any
   candidate strings it finds are collected.
2. **Verify** everything collected so far (§5). If a candidate clears the
   evidence bar, the loop stops immediately and returns it as **solved**.
3. **Adapt**: if a step *extracted or carved new files* (e.g. unzipped an
   archive, carved a trailing PNG, dumped a memory segment), those become new
   artifacts. Recon re-runs on them and fresh probe steps are queued. (Capped
   at 2 adaptation rounds to stay bounded.)
4. **Replan**: if the queue empties with no flag, the planner re-ranks the
   *remaining* solvers using everything newly discovered — optionally letting
   the LLM pick the single next action. (Capped at 2 replans.)

Already-tried `(solver, params)` combinations are remembered and skipped, so it
never loops on the same attempt.

### [5] Reporting — *"Show your work."*
`ReportingAgent` assembles a session record: the classification, every step and
its outcome, all candidates (verified and not), and — with `--timeline` — the
reasoning timeline. Sessions persist so you can revisit them later
(`flagforge sessions`, `flagforge report <id>`).

---

## 4. The solvers (where the real analysis lives)

Solvers are registered in `flagforge/solvers/registry.py` and each owns one CTF
family. They expose an *applicability* score (how likely they are to help given
the recon/classification) so the planner can order them:

| Solver | What it does | Key modules |
|---|---|---|
| **misc** | Catch-all quick wins, flag-shaped string sweeps | `misc/` |
| **crypto** | Encodings (base58/64url/ROT47/Morse/A1Z26), classical ciphers (Vigenère auto-recovery, affine, XOR), RSA (common-modulus, Wiener), JWT decode | `crypto/`, `analysis/jwt.py` |
| **hashing** | Hash identification + cracking (rules, wordlists, John & Hashcat wrappers) | `hashing/` |
| **forensics** | pcap / PNG-chunk / archive / PDF parsers, password-ZIP cracking (pyzipper), Volatility 3 memory analysis + streaming strings | `forensics/` |
| **stego** | LSB extraction, WAV & trailing-data stego | `steganography/` |
| **reverse** | Static + behavioural analysis, crafted-ELF handling | `reverse/` |
| **web** | Endpoint discovery against a live server | `web/` |
| **pwn** | pwntools `checksec`, ROP-gadget discovery, sandboxed dynamic runs | `pwn/`, `pwntools_adapter.py` |

A solver uses an external tool when present and a Python fallback otherwise.
`flagforge tools` prints what's installed, install hints, and sandbox status.

---

## 5. How a flag gets "verified" (and why it can't be faked)

`VerificationAgent` (`flagforge/agents/verifier.py`) sorts candidates and only
marks one **verified** if it clears one of these tiers, strongest first:

1. **Oracle match** — `sha256(candidate)` equals a hash you supplied via
   `--verify-sha256`. Guaranteed correct.
2. **Carried cryptographic proof** — e.g. a hash the hashing solver actually
   cracked back to this value.
3. **User-format match** — you passed `--flag-format "flag{...}"` and the
   candidate is a *full* match **and** has supporting evidence.
4. **Known-prefix + clean body** — no format given, but the candidate has a
   recognised CTF wrapper (`flag`/`ctf`/`pico`/…) **and** a clean,
   long-enough body, with evidence.

Anything that merely *looks* flag-shaped with an unknown prefix (e.g.
ciphertext that happens to contain `{...}`, or XOR brute-force output) is kept
as an **unverified candidate** and surfaced in the report — but never reported
as the answer. The process exits `0` only when a flag was genuinely verified,
`1` otherwise.

---

## 6. The optional accelerators

**External tools.** Probed at runtime via `flagforge/tools/`. On this machine
the CTF tools live in the Kali VM/WSL, not on the Windows PATH, so most runs use
the Python fallbacks — which is the whole point of the design.

**The LLM strategist.** Off by default. When enabled it is OpenAI-compatible
(`llm_base_url` defaults to a local Ollama endpoint, `llm_model` to `qwen2.5`).
It only influences *classification* and *which step to try next* — it is bounded
by `max_llm_calls` / `max_llm_tokens` and can never bless a flag. Enable per-run
with `--llm`, or persist it: `flagforge config --set llm_enabled=true`.

**The sandbox.** Untrusted/dynamic code (pwn runs, reverse behaviour) executes
through `flagforge/sandbox/`. `sandbox_mode` is `auto` by default (Docker if the
daemon is up, else a restricted subprocess, else off), with memory/CPU limits
and no network unless you opt in. The container is defined in `sandbox/Dockerfile`.

---

## 7. Knobs that change behaviour

From `flagforge/config/settings.py` (view/edit with `flagforge config`):

| Setting | Default | Effect |
|---|---|---|
| `max_steps` | 25 | Step budget for the core loop |
| `command_timeout_s` | 60 | Per-command timeout (`--timeout`) |
| `max_llm_calls` / `max_llm_tokens` | 20 / 60k | LLM spend ceiling |
| `llm_enabled` | false | Turn the strategist on |
| `sandbox_mode` | auto | `auto`/`docker`/`subprocess`/`off` |
| `network` | false | Allow network inside the sandbox |
| `wordlists` | — | Extra wordlists for hash/zip cracking |

---

## 8. Running it

```bash
# Solve a file, directory, or archive
flagforge solve ./challenge.zip
flagforge solve ./crypto.txt --flag-format "flag{...}"

# Natural-language challenge (no file)
flagforge solve --description "Find the hidden password in this ELF binary"

# Guaranteed verification via an oracle hash
flagforge solve ./c.txt --verify-sha256 <sha256-of-the-real-flag>

# Inspect only (recon + classify, no solving)
flagforge analyze ./challenge.bin

# What tools are available + sandbox status
flagforge tools

# Review past runs
flagforge sessions
flagforge report <session-id> --timeline
```

Invoke as `python -m flagforge <cmd>` or via the installed `flagforge`
entry point. Exit code is `0` on a verified flag, `1` otherwise.

---

*Repo: https://github.com/jayasuriyane04/FlagForge*
