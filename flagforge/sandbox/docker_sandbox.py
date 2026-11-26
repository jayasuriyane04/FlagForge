from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path

from ..config import Settings
from ..tools.runner import run_command, CommandResult
from ..utils.logging import get_logger

log = get_logger("sandbox")


def docker_available() -> bool:
    exe = shutil.which("docker")
    if not exe:
        return False
    r = run_command([exe, "info", "--format", "{{.ServerVersion}}"], timeout=10)
    return r.ok and bool(r.stdout.strip())


@dataclass
class SandboxStatus:
    mode: str                # docker | subprocess | unavailable
    docker: bool
    detail: str


class Sandbox:
    """Runs a command with least privilege.

    Docker mode (preferred for untrusted binaries) applies:
      --network none, --cap-drop ALL, --security-opt no-new-privileges,
      --read-only root fs, a tmpfs, memory/cpu/pids limits, and mounts only
      the challenge workdir. Never uses --privileged.

    If the Docker daemon is unreachable, untrusted-binary execution is refused
    (the caller is told to start Docker); deterministic Python solvers are
    unaffected and keep working.
    """

    def __init__(self, settings: Settings):
        self.s = settings
        self._docker = docker_available() if settings.sandbox_mode in ("auto", "docker") else False

    def status(self) -> SandboxStatus:
        if self.s.sandbox_mode == "off":
            return SandboxStatus("unavailable", False, "sandbox disabled in config")
        if self._docker:
            return SandboxStatus("docker", True, f"image={self.s.docker_image}")
        if self.s.sandbox_mode == "docker":
            return SandboxStatus("unavailable", False, "docker requested but daemon unreachable")
        return SandboxStatus("subprocess", False,
                             "docker daemon unreachable; only trusted/deterministic ops permitted")

    def can_run_untrusted(self) -> bool:
        return self._docker

    def build_docker_argv(self, argv: list[str], workdir: Path,
                          network: bool | None = None, writable: bool = False) -> list[str]:
        """Build the hardened `docker run` command (pure; unit-testable)."""
        net = self.s.network if network is None else network
        mount = f"{workdir.resolve()}:/work:{'rw' if writable else 'ro'}"
        return [
            "docker", "run", "--rm",
            "--network", "bridge" if net else "none",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--pids-limit", "128",
            "--memory", self.s.mem_limit,
            "--cpus", str(self.s.cpu_limit),
            "--read-only",
            "--tmpfs", "/tmp:size=64m",
            "-v", mount,
            "-w", "/work",
            self.s.docker_image,
            *argv,
        ]

    def run(self, argv: list[str], workdir: Path, timeout: int | None = None,
            network: bool | None = None, writable: bool = False) -> CommandResult:
        """Run argv against files in `workdir`. Requires Docker for untrusted code."""
        timeout = timeout or self.s.command_timeout_s
        if not self._docker:
            return CommandResult(
                argv=argv,
                error="refusing to run untrusted command without a sandbox: "
                      "start Docker Desktop or set sandbox_mode appropriately.",
            )
        docker_argv = self.build_docker_argv(argv, workdir, network, writable)
        log.info("sandbox run: %s", " ".join(argv))
        return run_command(docker_argv, timeout=timeout)
