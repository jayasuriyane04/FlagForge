"""Phase 3: adaptive replanning + constrained LLM strategist."""
import base64

from flagforge.agents import Orchestrator
from flagforge.agents.classifier import ClassificationAgent
from flagforge.agents.planner import PlanningAgent
from flagforge.agents.reconnaissance import ReconnaissanceAgent
from flagforge.config import Settings
from flagforge.ingest import ingest
from flagforge.models import Session
from flagforge.solvers import SolveContext
from flagforge.tools import default_registry


class MockLLM:
    def __init__(self, reply: str):
        self.reply = reply
        self.prompts: list[str] = []

    def complete(self, prompt, system=None, max_tokens=256):
        self.prompts.append(prompt)
        return self.reply


def _ctx(tmp_path, llm=None):
    ch = ingest(None, tmp_path / "wd", description="nothing solvable here at all")
    recon = ReconnaissanceAgent().run(ch)
    s = Settings()
    return SolveContext(challenge=ch, recon=recon, session=Session(),
                        settings=s, tools=default_registry(), llm=llm)


def test_replan_excludes_attempted(tmp_path):
    ctx = _ctx(tmp_path)
    cls = ClassificationAgent().run(ctx.recon)
    attempted = {"misc", "crypto"}
    steps = PlanningAgent().replan(cls, ctx, attempted)
    names = {s.solver for s in steps}
    assert "misc" not in names and "crypto" not in names
    assert all(s.reason.startswith("replan:") for s in steps)


def test_llm_next_action_validates_against_solver_set(tmp_path):
    ctx = _ctx(tmp_path, llm=MockLLM("I recommend the steganography solver next"))
    pick = PlanningAgent().llm_next_action(ctx, attempted=set())
    assert pick == "steganography"   # validated against the known solver set


def test_llm_next_action_rejects_unknown(tmp_path):
    ctx = _ctx(tmp_path, llm=MockLLM("run arbitrary_command_xyz"))
    assert PlanningAgent().llm_next_action(ctx, attempted=set()) is None


def test_llm_next_action_none_without_llm(tmp_path):
    ctx = _ctx(tmp_path, llm=None)
    assert PlanningAgent().llm_next_action(ctx, attempted=set()) is None


def test_orchestrator_consults_llm_when_plan_exhausted(tmp_path):
    mock = MockLLM("misc")
    p = tmp_path / "n.txt"
    p.write_text("truly nothing to find in this file\n" * 3)
    ch = ingest(str(p), tmp_path / "wd")
    out = Orchestrator(Settings(), llm=mock).solve(ch, session_id="t")
    assert not out.result.solved
    # The strategist prompt must have been issued during replanning.
    assert any("Remaining solver options" in pr for pr in mock.prompts)


def test_llm_does_not_break_solving(tmp_path):
    # With an LLM attached, a solvable challenge is still solved deterministically.
    mock = MockLLM("crypto")
    flag = "flag{llm_attached_still_works}"
    p = tmp_path / "m.txt"
    p.write_bytes(base64.b64encode(flag.encode()))
    ch = ingest(str(p), tmp_path / "wd")
    out = Orchestrator(Settings(), llm=mock).solve(ch, session_id="t")
    assert out.result.solved and out.result.flag == flag
