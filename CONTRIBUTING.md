# Contributing to FlagForge

Thanks for your interest! FlagForge is a research/portfolio project for
**authorized** CTF practice, education and security research.

## Setup

```bash
python -m venv .venv
.venv/Scripts/activate        # Windows  (source .venv/bin/activate on Unix)
pip install -e ".[all]"
pre-commit install            # optional: auto-lint on commit
```

## Before you push

```bash
ruff check .                  # lint (CI enforces this)
pytest                        # unit + integration + benchmark gate
python -m eval.benchmark      # should stay at 100%
```

## Ground rules

- **Never fabricate** flags, tool output, or successful executions. A flag is
  only reported when the Verifier has real evidence for it.
- **Deterministic first.** If a task can be solved with a reliable algorithm,
  implement it in Python; don't delegate it to the LLM.
- **No shell interpolation.** External tools are invoked as argv lists via
  `tools.runner.run_command`. Untrusted binaries run only in the sandbox.
- Keep modules small and independently testable.

## Adding a solver

1. Subclass `flagforge.solvers.base.Solver`; implement `applicable()` and
   `solve()`, returning real `FlagCandidate`s (use `ctx.scan(...)`).
2. Register it in `flagforge/solvers/registry.py`.
3. Add unit tests and, where it makes sense, a challenge under `challenges/`
   with a `meta.json` (read only by the eval harness, never the solver).

## Adding an external tool

Append a `ToolSpec` in `flagforge/tools/registry.py` with its categories and an
install hint. Solvers should use it only when `ctx.tools.is_available(name)`.
