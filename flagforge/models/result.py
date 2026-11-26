from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .enums import Category


@dataclass
class ReconFinding:
    """One discrete observation about an artifact."""

    artifact: str            # artifact name
    kind: str                # "magic", "strings", "entropy", "embedded", "encoding", "pattern"
    summary: str             # human readable
    detail: str = ""         # optional longer text
    weight: float = 0.0      # how strongly this points at a category (0..1)
    categories: list[Category] = field(default_factory=list)


@dataclass
class ReconReport:
    findings: list[ReconFinding] = field(default_factory=list)
    # Raw extracted data other agents/solvers can reuse.
    strings_by_artifact: dict[str, list[str]] = field(default_factory=dict)
    entropy_by_artifact: dict[str, float] = field(default_factory=dict)
    embedded_signatures: list[str] = field(default_factory=list)

    def add(self, finding: ReconFinding) -> None:
        self.findings.append(finding)

    def category_hints(self) -> dict[Category, float]:
        scores: dict[Category, float] = {}
        for f in self.findings:
            for c in f.categories:
                scores[c] = scores.get(c, 0.0) + f.weight
        return scores


@dataclass
class Classification:
    primary: Category
    scores: dict[Category, float] = field(default_factory=dict)
    rationale: str = ""
    source: str = "heuristic"       # "heuristic" or "llm"

    @property
    def ranked(self) -> list[tuple[Category, float]]:
        return sorted(self.scores.items(), key=lambda kv: kv[1], reverse=True)

    @property
    def secondary(self) -> list[Category]:
        return [c for c, s in self.ranked if c != self.primary and s > 0][:3]


@dataclass
class PlannedStep:
    solver: str                      # solver or tool name
    reason: str                      # why the agent chose this (explainability)
    params: dict = field(default_factory=dict)
    category: Category | None = None


@dataclass
class Plan:
    steps: list[PlannedStep] = field(default_factory=list)

    def __len__(self) -> int:
        return len(self.steps)


@dataclass
class FlagCandidate:
    value: str
    source: str                      # which solver/tool/command produced it
    confidence: float = 0.5
    verified: bool = False
    evidence: str = ""               # concrete proof it came from real output

    def __hash__(self) -> int:
        return hash(self.value)


@dataclass
class StepOutcome:
    """Result of executing one planned step."""

    step: PlannedStep
    ok: bool
    summary: str
    candidates: list[FlagCandidate] = field(default_factory=list)
    discoveries: dict = field(default_factory=dict)
    stdout: str = ""
    stderr: str = ""
    exit_code: int | None = None
    duration_s: float = 0.0
    artifacts_written: list[Path] = field(default_factory=list)


@dataclass
class SolveResult:
    solved: bool
    flag: str | None
    classification: Classification | None
    candidates: list[FlagCandidate] = field(default_factory=list)
    steps: list[StepOutcome] = field(default_factory=list)
    reason: str = ""                 # why we stopped
    session_id: str = ""
