from __future__ import annotations

from ..models import Classification, ReconReport, Session, SolveResult


class ReportingAgent:
    """Assemble a structured final report (dict) that the CLI renders and the
    memory store persists."""

    def build(
        self,
        session: Session,
        challenge_source: str,
        classification: Classification | None,
        recon: ReconReport | None,
        result: SolveResult,
    ) -> dict:
        report = {
            "session_id": session.id,
            "source": challenge_source,
            "elapsed_s": round(session.elapsed, 2),
            "solved": result.solved,
            "flag": result.flag,
            "stop_reason": result.reason,
            "classification": None,
            "recon": {},
            "strategy": [],
            "tools_used": [],
            "commands": [],
            "discoveries": {},
            "candidates": [],
            "failed_attempts": [],
        }

        # Full reasoning timeline (recon -> classify -> plan -> execute -> ...).
        t0 = session.created
        report["timeline"] = [
            {"t": round(rec.timestamp - t0, 3), "stage": str(rec.stage.value),
             "action": rec.action, "detail": rec.detail}
            for rec in session.history
        ]

        if classification:
            report["classification"] = {
                "primary": classification.primary.value,
                "primary_label": classification.primary.label,
                "secondary": [c.value for c in classification.secondary],
                "scores": {c.value: s for c, s in classification.scores.items()},
                "rationale": classification.rationale,
                "source": classification.source,
            }

        if recon:
            report["recon"] = {
                "findings": [
                    {"artifact": f.artifact, "kind": f.kind, "summary": f.summary}
                    for f in recon.findings
                ],
                "entropy": recon.entropy_by_artifact,
                "embedded_signatures": recon.embedded_signatures,
            }

        for outcome in result.steps:
            entry = {
                "solver": outcome.step.solver,
                "reason": outcome.step.reason,
                "ok": outcome.ok,
                "summary": outcome.summary,
                "duration_s": round(outcome.duration_s, 2),
                "notes": outcome.stdout.splitlines() if outcome.stdout else [],
            }
            report["strategy"].append(entry)
            if outcome.step.solver not in report["tools_used"]:
                report["tools_used"].append(outcome.step.solver)
            if outcome.discoveries:
                report["discoveries"][outcome.step.solver] = outcome.discoveries
            if not outcome.ok and not outcome.candidates:
                report["failed_attempts"].append(f"{outcome.step.solver}: {outcome.summary}")

        for c in result.candidates:
            report["candidates"].append({
                "value": c.value,
                "source": c.source,
                "confidence": round(c.confidence, 2),
                "verified": c.verified,
                "evidence": c.evidence,
            })

        report["explanation"] = self._explain(result)
        return report

    def _explain(self, result: SolveResult) -> str:
        if result.solved and result.flag:
            winner = next((c for c in result.candidates if c.value == result.flag), None)
            how = f" via {winner.source}" if winner else ""
            basis = f" [{winner.evidence}]" if winner and winner.evidence else ""
            return f"Flag recovered{how}: {result.flag}{basis}"
        if result.candidates:
            return ("No verified flag. Unverified candidates were found — these need "
                    "manual review or a correct flag format.")
        return "No flag or candidate found. The challenge may need more input, more tools, or a different approach."
