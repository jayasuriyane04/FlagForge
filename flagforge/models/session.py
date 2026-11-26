from __future__ import annotations

import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .enums import Stage
from .result import FlagCandidate, StepOutcome


@dataclass
class ActionRecord:
    """A single logged action in the agent loop (for history + loop detection)."""

    stage: Stage
    action: str
    detail: str = ""
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["stage"] = str(self.stage.value)
        return d


@dataclass
class Session:
    """Everything FlagForge knows and did for one challenge run."""

    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    created: float = field(default_factory=time.time)
    source: str = ""
    workdir: Path | None = None
    history: list[ActionRecord] = field(default_factory=list)
    candidates: list[FlagCandidate] = field(default_factory=list)
    outcomes: list[StepOutcome] = field(default_factory=list)
    attempted_steps: set[str] = field(default_factory=set)   # loop detection
    status: str = "running"
    flag: str | None = None

    def log(self, stage: Stage, action: str, detail: str = "") -> ActionRecord:
        rec = ActionRecord(stage=stage, action=action, detail=detail)
        self.history.append(rec)
        return rec

    def step_signature(self, solver: str, params: dict) -> str:
        items = ",".join(f"{k}={v}" for k, v in sorted(params.items()))
        return f"{solver}({items})"

    def already_attempted(self, solver: str, params: dict) -> bool:
        return self.step_signature(solver, params) in self.attempted_steps

    def mark_attempted(self, solver: str, params: dict) -> None:
        self.attempted_steps.add(self.step_signature(solver, params))

    @property
    def elapsed(self) -> float:
        return time.time() - self.created
