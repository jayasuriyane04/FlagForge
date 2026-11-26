from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from ..analysis import identify_kind
from ..config import Settings
from ..models import (
    Challenge,
    Classification,
    PlannedStep,
    ReconReport,
    Session,
    SolveResult,
    Stage,
)
from ..models.challenge import Artifact
from ..solvers import SolveContext
from ..utils.logging import get_logger
from .classifier import ClassificationAgent
from .executor import ExecutionAgent
from .planner import PlanningAgent
from .reconnaissance import ReconnaissanceAgent
from .reporter import ReportingAgent
from .verifier import VerificationAgent

log = get_logger("agent.orchestrator")

Observer = Callable[[str, dict], None]
_ADAPT_SOLVERS = ("misc", "crypto", "hashing", "stego", "forensics")


@dataclass
class RunOutput:
    result: SolveResult
    report: dict
    session: Session
    classification: Classification | None
    recon: ReconReport | None


class Orchestrator:
    """Runs the full autonomous loop for one challenge."""

    def __init__(self, settings: Settings, llm=None, tools=None):
        self.settings = settings
        self.llm = llm
        from ..sandbox import Sandbox
        from ..tools import default_registry
        self.tools = tools or default_registry()
        self.sandbox = Sandbox(settings)
        self.recon_agent = ReconnaissanceAgent()
        self.classifier = ClassificationAgent()
        self.planner = PlanningAgent()
        self.executor = ExecutionAgent()
        self.verifier = VerificationAgent()
        self.reporter = ReportingAgent()

    def solve(self, challenge: Challenge, observer: Observer | None = None,
              verify_sha256: str | None = None, session_id: str | None = None) -> RunOutput:
        obs = observer or (lambda stage, detail: None)
        session = Session(source=challenge.source, workdir=challenge.workdir)
        if session_id:
            session.id = session_id

        # 1-2) Reconnaissance
        session.log(Stage.RECON, "reconnaissance")
        obs("recon", {"msg": "inspecting artifacts"})
        recon = self.recon_agent.run(challenge)
        obs("recon", {"findings": len(recon.findings)})

        # 3) Classification
        session.log(Stage.CLASSIFY, "classify")
        classification = self.classifier.run(recon, llm=self.llm)
        obs("classify", {"primary": classification.primary.label,
                         "secondary": [c.label for c in classification.secondary],
                         "rationale": classification.rationale})

        # Shared context
        ctx = SolveContext(challenge=challenge, recon=recon, session=session,
                           settings=self.settings, tools=self.tools, llm=self.llm,
                           sandbox=self.sandbox)

        # 4) Plan
        session.log(Stage.PLAN, "plan")
        plan = self.planner.run(classification, ctx)
        obs("plan", {"steps": [(s.solver, s.reason) for s in plan.steps]})

        # 5-9) Execute / analyse / adapt loop
        result = self._loop(ctx, plan, classification, obs, verify_sha256)

        # Report
        session.log(Stage.REPORT, "report")
        report = self.reporter.build(session, challenge.source, classification, recon, result)
        obs("report", {"solved": result.solved, "flag": result.flag})
        session.status = "solved" if result.solved else "exhausted"
        session.flag = result.flag

        return RunOutput(result=result, report=report, session=session,
                         classification=classification, recon=recon)

    # ------------------------------------------------------------------ #
    def _loop(self, ctx, plan, classification, obs, verify_sha256) -> SolveResult:
        session = ctx.session
        queue: list[PlannedStep] = list(plan.steps)
        executed = 0
        adaptations = 0
        replans = 0
        attempted_names: set[str] = set()
        all_candidates = session.candidates

        while executed < self.settings.max_steps:
            if not queue:
                # Plan exhausted without a flag: re-rank remaining solvers by
                # their *current* applicability (which may have risen from new
                # discoveries), optionally letting the LLM pick what to try next.
                if replans >= 2:
                    break
                replans += 1
                new_steps = self.planner.replan(classification, ctx, attempted_names)
                nxt = self.planner.llm_next_action(ctx, attempted_names)
                if nxt:
                    new_steps.sort(key=lambda s: s.solver != nxt)   # LLM pick first
                if not new_steps:
                    break
                obs("replan", {"n": replans, "steps": [s.solver for s in new_steps],
                               "llm_pick": nxt})
                session.log(Stage.PLAN, "replan", f"{len(new_steps)} step(s); llm_pick={nxt}")
                queue.extend(new_steps)
                continue

            step = queue.pop(0)
            attempted_names.add(step.solver)
            if session.already_attempted(step.solver, step.params):
                continue
            session.mark_attempted(step.solver, step.params)
            executed += 1

            obs("execute", {"n": executed, "solver": step.solver, "reason": step.reason})
            session.log(Stage.EXECUTE, step.solver, step.reason)
            outcome = self.executor.run_step(step, ctx)
            session.outcomes.append(outcome)
            all_candidates.extend(outcome.candidates)

            obs("step_result", {"solver": step.solver, "ok": outcome.ok,
                                "summary": outcome.summary,
                                "candidates": len(outcome.candidates),
                                "notes": outcome.stdout.splitlines()[:6]})

            # Verify what we have so far.
            ranked = self.verifier.verify(
                _dedupe(all_candidates),
                flag_format=ctx.flag_format,
                verify_sha256=verify_sha256,
            )
            session.candidates = ranked
            all_candidates = ranked
            best = self.verifier.best_verified(ranked)
            if best:
                obs("verify", {"flag": best.value, "basis": best.evidence})
                session.log(Stage.VERIFY, "verified flag", best.value)
                return SolveResult(solved=True, flag=best.value, classification=classification,
                                   candidates=ranked, steps=session.outcomes,
                                   reason=f"verified via {best.source}", session_id=session.id)

            # Adapt: newly extracted/carved files become new artifacts to probe.
            if outcome.artifacts_written and adaptations < 2:
                new = self._absorb_artifacts(ctx.challenge, outcome.artifacts_written)
                if new:
                    adaptations += 1
                    obs("adapt", {"new_artifacts": [a.name for a in new]})
                    session.log(Stage.PLAN, "adapt", f"{len(new)} new artifact(s)")
                    ctx.recon = self.recon_agent.run(ctx.challenge)
                    for sname in _ADAPT_SOLVERS:
                        if not session.already_attempted(sname, {}):
                            queue.append(PlannedStep(sname, reason="adapt: probe newly extracted files"))

        # Exhausted / no verified flag.
        ranked = self.verifier.verify(_dedupe(all_candidates), flag_format=ctx.flag_format,
                                      verify_sha256=verify_sha256)
        reason = ("step budget exhausted" if executed >= self.settings.max_steps
                  else "all planned steps attempted")
        if ranked:
            reason += f"; {len(ranked)} unverified candidate(s) found"
        return SolveResult(solved=False, flag=None, classification=classification,
                           candidates=ranked, steps=session.outcomes, reason=reason,
                           session_id=session.id)

    def _absorb_artifacts(self, challenge: Challenge, paths) -> list[Artifact]:
        existing = {str(a.path) for a in challenge.artifacts}
        added: list[Artifact] = []
        for p in paths:
            if str(p) in existing or not p.is_file():
                continue
            art = Artifact.from_path(p, origin="extracted")
            try:
                head = art.read_bytes(8192)
                art.kind, art.file_type = identify_kind(head)
            except OSError:
                continue
            challenge.artifacts.append(art)
            added.append(art)
        return added


def _dedupe(cands):
    seen = {}
    for c in cands:
        if c.value not in seen or c.confidence > seen[c.value].confidence:
            seen[c.value] = c
    return list(seen.values())
