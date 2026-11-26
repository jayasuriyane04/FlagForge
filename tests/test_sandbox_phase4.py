"""Phase 4: hardened Docker sandbox command construction + safe degradation."""
from pathlib import Path

from flagforge.config import Settings
from flagforge.sandbox import Sandbox


def test_build_docker_argv_is_hardened(tmp_path):
    s = Sandbox(Settings(sandbox_mode="off", mem_limit="256m", cpu_limit="0.5"))
    argv = s.build_docker_argv(["./bin"], tmp_path, network=False, writable=False)
    joined = " ".join(argv)
    assert "--network none" in joined            # no network by default
    assert "--cap-drop ALL" in joined            # all capabilities dropped
    assert "no-new-privileges" in joined
    assert "--read-only" in joined
    assert "--memory 256m" in joined
    assert "--cpus 0.5" in joined
    assert ":ro" in joined                        # challenge dir mounted read-only
    assert "--privileged" not in joined           # never privileged


def test_build_docker_argv_network_and_writable(tmp_path):
    s = Sandbox(Settings(sandbox_mode="off"))
    argv = s.build_docker_argv(["x"], tmp_path, network=True, writable=True)
    joined = " ".join(argv)
    assert "--network bridge" in joined
    assert ":rw" in joined


def test_run_refuses_without_docker(tmp_path):
    s = Sandbox(Settings(sandbox_mode="off"))
    assert not s.can_run_untrusted()
    r = s.run(["./bin"], workdir=tmp_path)
    assert r.error and "sandbox" in r.error.lower()


def test_pwn_solver_degrades_without_sandbox(tmp_path):
    # An ELF with a flag in .rodata: static triage still works, dynamic is skipped.
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "challenges"))
    import generate

    from flagforge.agents.reconnaissance import ReconnaissanceAgent
    from flagforge.ingest import ingest
    from flagforge.models import Session
    from flagforge.solvers import SolveContext
    from flagforge.solvers.pwn import PwnSolver
    from flagforge.tools import default_registry

    p = tmp_path / "prog"
    p.write_bytes(generate.make_minimal_elf(b"flag{pwn_static}\x00"))
    ch = ingest(str(p), tmp_path / "wd")
    recon = ReconnaissanceAgent().run(ch)
    ctx = SolveContext(challenge=ch, recon=recon, session=Session(),
                       settings=Settings(sandbox_mode="off"), tools=default_registry(),
                       sandbox=Sandbox(Settings(sandbox_mode="off")))
    res = PwnSolver().solve(ctx, {})
    assert any("dynamic execution skipped" in n for n in res.notes)
