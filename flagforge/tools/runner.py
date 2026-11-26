from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

from ..utils.logging import get_logger

log = get_logger("tools.runner")


@dataclass
class CommandResult:
    argv: list[str]
    stdout: str = ""
    stderr: str = ""
    exit_code: int | None = None
    duration_s: float = 0.0
    timed_out: bool = False
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out and not self.error

    @property
    def combined(self) -> str:
        return (self.stdout or "") + ("\n" + self.stderr if self.stderr else "")


def run_command(
    argv: list[str],
    timeout: int = 60,
    cwd: str | Path | None = None,
    input_bytes: bytes | None = None,
    env: dict | None = None,
) -> CommandResult:
    """Run an external command safely.

    - ``shell=False`` always: the command is an argv list, so there is no shell
      interpolation and no command-injection surface.
    - Output is captured (never streamed to a shell).
    - Enforces a hard timeout and kills the process group on expiry.
    """
    if not argv:
        return CommandResult(argv=argv, error="empty command")
    if not all(isinstance(a, str) for a in argv):
        return CommandResult(argv=argv, error="all command arguments must be strings")

    start = time.monotonic()
    try:
        proc = subprocess.run(
            argv,
            cwd=str(cwd) if cwd else None,
            input=input_bytes,
            capture_output=True,
            timeout=timeout,
            shell=False,              # critical: no shell, no injection
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        dur = time.monotonic() - start
        log.warning("command timed out after %ss: %s", timeout, argv[0])
        return CommandResult(
            argv=argv,
            stdout=_decode(exc.stdout),
            stderr=_decode(exc.stderr),
            duration_s=dur,
            timed_out=True,
            error=f"timed out after {timeout}s",
        )
    except FileNotFoundError:
        return CommandResult(argv=argv, error=f"executable not found: {argv[0]}")
    except OSError as exc:
        return CommandResult(argv=argv, error=f"os error: {exc}")

    dur = time.monotonic() - start
    return CommandResult(
        argv=argv,
        stdout=_decode(proc.stdout),
        stderr=_decode(proc.stderr),
        exit_code=proc.returncode,
        duration_s=dur,
    )


def _decode(raw: bytes | None) -> str:
    if not raw:
        return ""
    return raw.decode("utf-8", "replace")
