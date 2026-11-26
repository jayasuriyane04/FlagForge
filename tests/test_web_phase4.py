"""Phase 4 web: endpoint discovery against a live local challenge server."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from flagforge.config import Settings
from flagforge.ingest import ingest
from flagforge.agents import Orchestrator
from flagforge.solvers.web.solver import WebSolver

FLAG = "flag{robots_led_me_here}"


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):   # silence
        pass

    def do_GET(self):
        if self.path == "/robots.txt":
            body = b"User-agent: *\nDisallow: /s3cr3t\n"
        elif self.path.startswith("/s3cr3t"):
            body = FLAG.encode()
        else:
            body = b"<html><body>nothing to see</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port}/"
    httpd.shutdown()


def test_discover_builds_common_endpoints():
    eps = WebSolver()._discover("http://127.0.0.1:8000/")
    assert any(e.endswith("/robots.txt") for e in eps)
    assert any(e.endswith("/flag.txt") for e in eps)


def test_web_solver_follows_robots(server, tmp_path):
    ch = ingest(None, tmp_path / "wd",
                description=f"authorized local web challenge at {server}")
    out = Orchestrator(Settings()).solve(ch, session_id="web")
    assert out.result.solved
    assert out.result.flag == FLAG


def test_web_refuses_unauthorized_remote(tmp_path):
    ch = ingest(None, tmp_path / "wd",
                description="look at http://example.com/ for the flag")
    out = Orchestrator(Settings()).solve(ch, session_id="web2")
    # Must not have fetched a remote host; no verified flag from web.
    assert not out.result.solved
