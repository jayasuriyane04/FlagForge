# FlagForge — Architecture

## Design goals

1. **Genuinely autonomous** — not an LLM that prints commands. A real loop
   that runs tools, reads output, adapts, and verifies.
2. **Deterministic-first** — known decoding/crypto/analysis is pure Python.
   The LLM is optional and never required.
3. **Honest** — no fabricated flags, tool output or successful executions. A
   flag is reported only with evidence.
4. **Modular & testable** — reasoning, execution and verification are separate;
   every solver runs independently.

## Module map

```
flagforge/
  cli/            Typer + Rich interface (app.py) and live dashboard (display.py)
  config/         Settings dataclass; env + ~/.flagforge/config.json
  models/         Dataclasses: Challenge/Artifact, ReconReport, Classification,
                  Plan, FlagCandidate, StepOutcome, SolveResult, Session; enums
  analysis/       File signatures: identify_kind, scan_embedded, carve
  agents/
    reconnaissance.py  inspect artifacts -> ReconReport (magic, entropy,
                       strings, embedded files, encoding/hash hints)
    classifier.py      evidence -> category scores (+ optional LLM refine)
    planner.py         classification + solver.applicable() -> ordered Plan
    executor.py        run one solver step, capture real output
    verifier.py        evidence-based verification tiers + ranking
    reporter.py        assemble the structured final report
    orchestrator.py    the reasoning loop (budgets, loop detection, adapt)
  solvers/
    base.py         Solver ABC + SolveContext (+ sandbox) + SolverResult
    registry.py     solver discovery + category routing
    crypto/         encodings, classical (Caesar/Vigenère-auto/affine/...),
                    xor, rsa, scoring, solver
    hashing/        identify, crack (hashlib + rules), external (John/Hashcat), solver
    forensics/      parsers (pcap/PNG-chunks/archives/PDF), carving, solver
    steganography/  lsb (image LSB + WAV + trailing), solver
    reverse/        static_analysis (ELF/PE + analyze_binary), solver
    web/            authorized-target inspection + endpoint discovery
    pwn/            static triage + sandboxed dynamic run
    misc/           always-on plain-sight scan
  tools/          ToolRegistry (availability probing) + safe runner (no shell)
  sandbox/        Docker sandbox (hardened) + Dockerfile
  llm/            provider-independent OpenAI-compatible client (optional)
  memory/         SessionStore (JSON report per session)
  utils/          logging, flag detection, byte analysis
challenges/       generator + generated local test challenges + meta.json
eval/             automated benchmark harness
tests/            pytest unit + end-to-end tests
```

## Data flow

`Challenge` (artifacts + description) → **Recon** produces a `ReconReport`
(findings carry category weights) → **Classifier** turns weights into a
`Classification` → a shared `SolveContext` is built (challenge, recon, session,
settings, tools, optional llm, scratch) → **Planner** ranks solvers by category
match and `applicable()` into a `Plan`.

The **Orchestrator** loop pops steps, calls the **Executor** (→ `StepOutcome`
with real output + `FlagCandidate`s), runs the **Verifier** after every step,
and stops on the first *verified* candidate. Solvers that extract/carve new
files trigger an **adapt** pass: new artifacts are absorbed, recon re-runs, and
cheap scanners are re-enqueued. Loop detection prevents repeating a step;
budgets (`max_steps`, timeouts, LLM calls/tokens) bound the run.

## Verification tiers (strongest first)

1. **Oracle** — `sha256(candidate) == --verify-sha256`.
2. **Carried proof** — e.g. a cracked hash (`md5(pt) == hash`).
3. **User format** — candidate full-matches a user-supplied `--flag-format`
   (matched against *only* that format, never the permissive defaults).
4. **Known wrapper** — a known CTF prefix (`flag/ctf/pico/…`) with a clean,
   long-enough body.

Anything else that merely *looks* flag-shaped stays an **unverified candidate**.
Brute-force transforms additionally require the flag to **dominate a clean
line**, which rejects coincidental `ctf{...}` fragments buried in XOR/cipher
garbage.

## Extending

Add a solver by subclassing `Solver` (implement `applicable()` + `solve()`),
returning real `FlagCandidate`s via `ctx.scan(...)`, and registering it in
`solvers/registry.py`. Add a tool by appending a `ToolSpec` in
`tools/registry.py`. Add a benchmark challenge under `challenges/<name>/` with a
`meta.json` (read only by the eval harness, never the solver).
