"""End-to-end and agent-pipeline tests using self-contained challenges."""
import base64
import hashlib

import pytest

from flagforge.config import Settings
from flagforge.ingest import ingest
from flagforge.agents import Orchestrator, ReconnaissanceAgent, ClassificationAgent
from flagforge.models import Category
from flagforge.tools import default_registry
from flagforge.sandbox import Sandbox


def _solve(path, tmp_path, **kw):
    settings = Settings()
    ch = ingest(str(path), tmp_path / "wd", **kw)
    return Orchestrator(settings).solve(ch, session_id="test").result


def test_e2e_base64(tmp_path):
    flag = "flag{e2e_base64}"
    p = tmp_path / "m.txt"
    p.write_bytes(base64.b64encode(flag.encode()))
    res = _solve(p, tmp_path)
    assert res.solved and res.flag == flag


def test_e2e_caesar(tmp_path):
    # 'flag{caesar_e2e}' shifted +3
    p = tmp_path / "c.txt"
    p.write_text("iodj{fdhvdu_h2h}")
    res = _solve(p, tmp_path)
    assert res.solved and res.flag == "flag{caesar_e2e}"


def test_e2e_single_byte_xor_hex(tmp_path):
    flag = b"flag{xor_e2e_test}"
    xored = bytes(b ^ 0x2a for b in flag).hex()
    p = tmp_path / "c.hex"
    p.write_text(xored)
    res = _solve(p, tmp_path)
    assert res.solved and res.flag == flag.decode()


def test_e2e_md5_crack(tmp_path):
    p = tmp_path / "h.txt"
    p.write_text(hashlib.md5(b"letmein").hexdigest())
    res = _solve(p, tmp_path)
    assert res.solved and res.flag == "letmein"


def test_e2e_description_only(tmp_path):
    settings = Settings()
    ch = ingest(None, tmp_path / "wd",
                description="the flag is flag{from_description} hidden in plain text")
    res = Orchestrator(settings).solve(ch, session_id="t").result
    assert res.solved and res.flag == "flag{from_description}"


def test_no_false_positive_on_plain_text(tmp_path):
    # A file with no flag must not yield a verified flag.
    p = tmp_path / "n.txt"
    p.write_text("there is absolutely nothing hidden in this boring file\n" * 5)
    res = _solve(p, tmp_path)
    assert not res.solved
    assert res.flag is None


def test_recon_and_classify_elf_bytes(tmp_path):
    p = tmp_path / "prog"
    p.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 60 + b"/bin/sh\x00puts\x00")
    ch = ingest(str(p), tmp_path / "wd")
    recon = ReconnaissanceAgent().run(ch)
    cls = ClassificationAgent().run(recon)
    assert cls.primary in (Category.REVERSE, Category.PWN)


def test_tool_registry_python_tools_available():
    reg = default_registry()
    assert reg.is_available("encodings")      # pure-python, always available
    assert reg.is_available("hash-crack")


def test_sandbox_status_without_docker():
    s = Sandbox(Settings(sandbox_mode="subprocess"))
    st = s.status()
    assert st.mode in ("subprocess", "docker", "unavailable")
    # Untrusted execution must be refused without a working docker sandbox.
    if not st.docker:
        r = s.run(["echo", "hi"], workdir=__import__("pathlib").Path("."))
        assert r.error
