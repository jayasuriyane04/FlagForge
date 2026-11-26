from __future__ import annotations

from functools import lru_cache

from ..models.enums import Category
from .base import Solver
from .crypto import CryptoSolver
from .hashing import HashingSolver
from .forensics import ForensicsSolver
from .steganography import StegoSolver
from .reverse import ReverseSolver
from .web import WebSolver
from .pwn import PwnSolver
from .misc import MiscSolver


def all_solvers() -> list[Solver]:
    return [
        MiscSolver(),
        CryptoSolver(),
        HashingSolver(),
        ForensicsSolver(),
        StegoSolver(),
        ReverseSolver(),
        WebSolver(),
        PwnSolver(),
    ]


@lru_cache(maxsize=1)
def solver_map() -> dict[str, Solver]:
    return {s.name: s for s in all_solvers()}


def solvers_for(category: Category) -> list[Solver]:
    return [s for s in all_solvers() if category in s.categories]


def get_solver(name: str) -> Solver | None:
    return solver_map().get(name)
