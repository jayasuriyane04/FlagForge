"""Category-specific solver modules and the solver registry."""

from .base import Solver, SolveContext, SolverResult
from .registry import all_solvers, solver_map, solvers_for, get_solver

__all__ = [
    "Solver",
    "SolveContext",
    "SolverResult",
    "all_solvers",
    "solver_map",
    "solvers_for",
    "get_solver",
]
