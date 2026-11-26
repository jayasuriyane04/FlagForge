"""Category-specific solver modules and the solver registry."""

from .base import SolveContext, Solver, SolverResult
from .registry import all_solvers, get_solver, solver_map, solvers_for

__all__ = [
    "Solver",
    "SolveContext",
    "SolverResult",
    "all_solvers",
    "solver_map",
    "solvers_for",
    "get_solver",
]
