from __future__ import annotations

from ..models import Category, Classification, Plan, PlannedStep
from ..solvers import SolveContext, all_solvers
from ..utils.logging import get_logger

log = get_logger("agent.plan")


class PlanningAgent:
    """Turn a classification into an ordered, de-duplicated plan of solver steps.

    Ordering rules (cheap + informative first):
      1. The always-on MISC baseline scan.
      2. Solvers matching the primary category.
      3. Solvers matching secondary categories.
      4. Any remaining solver whose own applicability() is non-trivial.
    Each step records *why* it was chosen, for explainability.
    """

    def run(self, classification: Classification, ctx: SolveContext) -> Plan:
        solvers = all_solvers()
        applic = {s.name: s.applicable(ctx) for s in solvers}

        primary = classification.primary
        secondary = set(classification.secondary)

        def rank(s):
            cat_boost = 0
            if primary in s.categories:
                cat_boost = 2
            elif secondary & set(s.categories):
                cat_boost = 1
            # higher cat_boost first, then higher applicability, then cheaper priority
            return (-cat_boost, -applic[s.name], s.priority)

        steps: list[PlannedStep] = []
        seen: set[str] = set()
        for s in sorted(solvers, key=rank):
            score = applic[s.name]
            if s.name in seen:
                continue
            # Skip solvers with essentially zero relevance (keeps the loop tight).
            if score < 0.15 and primary not in s.categories:
                continue
            seen.add(s.name)
            reason = self._reason(s.name, primary, secondary, score)
            steps.append(PlannedStep(solver=s.name, reason=reason,
                                     category=s.categories[0] if s.categories else None))

        log.info("planned %d step(s): %s", len(steps), [s.solver for s in steps])
        return Plan(steps=steps)

    def _reason(self, name: str, primary: Category, secondary: set, score: float) -> str:
        if name == "misc":
            return "baseline: flags are often in plain sight (cheap, run first)"
        from ..solvers import get_solver
        s = get_solver(name)
        cats = {c for c in (s.categories if s else [])}
        if primary in cats:
            return f"matches primary category '{primary.value}' (applicability {score:.2f})"
        if secondary & cats:
            return f"matches a secondary category (applicability {score:.2f})"
        return f"self-reported applicability {score:.2f}"
