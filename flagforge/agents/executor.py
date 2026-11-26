from __future__ import annotations

import time

from ..models import PlannedStep, StepOutcome
from ..solvers import SolveContext, get_solver
from ..utils.logging import get_logger

log = get_logger("agent.execute")


class ExecutionAgent:
    """Run a single planned step by delegating to its solver, capturing real
    output, timing, and any flag candidates. Never fabricates results."""

    def run_step(self, step: PlannedStep, ctx: SolveContext) -> StepOutcome:
        solver = get_solver(step.solver)
        start = time.monotonic()
        if solver is None:
            return StepOutcome(step=step, ok=False, summary=f"unknown solver '{step.solver}'",
                               duration_s=0.0)
        try:
            result = solver.solve(ctx, step.params)
        except Exception as exc:  # a solver failure must not crash the loop
            log.exception("solver %s raised", step.solver)
            return StepOutcome(step=step, ok=False,
                               summary=f"solver '{step.solver}' error: {exc}",
                               stderr=str(exc), duration_s=time.monotonic() - start)

        dur = time.monotonic() - start
        # Share discoveries so later solvers can build on them.
        if result.discoveries:
            ctx.scratch.setdefault("discoveries", {})[step.solver] = result.discoveries

        outcome = StepOutcome(
            step=step,
            ok=result.ok,
            summary=result.summary,
            candidates=result.candidates,
            discoveries=result.discoveries,
            stdout="\n".join(result.notes),
            duration_s=dur,
            artifacts_written=result.artifacts_written,
        )
        log.info("step %s -> ok=%s cand=%d (%.2fs)",
                 step.solver, outcome.ok, len(outcome.candidates), dur)
        return outcome
