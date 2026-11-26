"""Phase 3: reporting includes a reasoning timeline and session history."""
import base64

from flagforge.agents import Orchestrator
from flagforge.config import Settings
from flagforge.ingest import ingest
from flagforge.memory import SessionStore


def test_report_has_timeline(tmp_path):
    flag = "flag{timeline_test}"
    p = tmp_path / "m.txt"
    p.write_bytes(base64.b64encode(flag.encode()))
    ch = ingest(str(p), tmp_path / "wd")
    out = Orchestrator(Settings()).solve(ch, session_id="tl")
    tl = out.report["timeline"]
    assert tl, "timeline should not be empty"
    stages = [e["stage"] for e in tl]
    for expected in ("recon", "classify", "plan", "execute", "report"):
        assert expected in stages
    # times are monotonic non-negative
    times = [e["t"] for e in tl]
    assert times == sorted(times)
    assert all(t >= 0 for t in times)


def test_session_store_roundtrip(tmp_path):
    store = SessionStore(root=tmp_path / "sessions")
    report = {"session_id": "abc", "solved": True, "flag": "flag{x}", "source": "u"}
    path = store.save(report)
    assert path.exists()
    loaded = store.load("abc")
    assert loaded["flag"] == "flag{x}"
    listed = store.list_sessions()
    assert any(s["session_id"] == "abc" for s in listed)
