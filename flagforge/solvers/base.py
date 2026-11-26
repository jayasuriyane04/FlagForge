from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

from ..models import Category, Challenge, FlagCandidate, ReconReport, Session
from ..config import Settings
from ..tools import ToolRegistry
from ..utils.flags import find_flags


@dataclass
class SolveContext:
    """Everything a solver needs. Shared, read-mostly state."""

    challenge: Challenge
    recon: ReconReport
    session: Session
    settings: Settings
    tools: ToolRegistry
    llm: object | None = None        # LLMClient or None (optional)
    sandbox: object | None = None    # Sandbox or None (for untrusted execution)
    scratch: dict = field(default_factory=dict)   # cross-solver shared discoveries

    @property
    def flag_format(self) -> str | None:
        return self.challenge.flag_format or self.settings.default_flag_format

    def scan(self, text: str, source: str, confidence: float = 0.6) -> list[FlagCandidate]:
        """Scan arbitrary text for flag-like substrings and build candidates."""
        out = []
        for val in find_flags(text, self.flag_format):
            out.append(
                FlagCandidate(
                    value=val,
                    source=source,
                    confidence=confidence,
                    evidence=_snippet(text, val),
                )
            )
        return out


def _snippet(text: str, needle: str, width: int = 60) -> str:
    i = text.find(needle)
    if i < 0:
        return needle
    start = max(0, i - width)
    end = min(len(text), i + len(needle) + width)
    return text[start:end].replace("\n", " ")


@dataclass
class SolverResult:
    ok: bool
    summary: str
    candidates: list[FlagCandidate] = field(default_factory=list)
    discoveries: dict = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    artifacts_written: list[Path] = field(default_factory=list)

    @classmethod
    def nothing(cls, summary: str = "no result") -> "SolverResult":
        return cls(ok=False, summary=summary)


class Solver(ABC):
    """Base class for all category solvers."""

    name: str = "base"
    categories: list[Category] = []
    # Lower number = cheaper / more informative => run earlier.
    priority: int = 50

    @abstractmethod
    def applicable(self, ctx: SolveContext) -> float:
        """Return 0..1 estimate of how relevant this solver is to the challenge."""

    @abstractmethod
    def solve(self, ctx: SolveContext, params: dict) -> SolverResult:
        """Do the real work. Must never fabricate flags or output."""
