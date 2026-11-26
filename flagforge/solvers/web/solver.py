from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

from ...models import Category, FlagCandidate
from ..base import SolveContext, Solver, SolverResult

_URL_RE = re.compile(r"https?://[^\s'\"<>]+")
# Only these hosts are treated as implicitly-authorized local challenge targets.
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1"}
# Common CTF web endpoints probed on authorized targets.
_COMMON_PATHS = [
    "robots.txt", "flag", "flag.txt", "secret", "admin", "index.html",
    "sitemap.xml", ".git/HEAD", "backup", "hidden", "s3cr3t", "api/flag",
]


class WebSolver(Solver):
    """Inspects an *explicitly authorized* web target. By policy it will not
    touch a remote host unless the user authorizes it (``authorized=True`` in
    the step params, or an ``[authorized]`` tag in the challenge hints).
    Local/loopback challenge servers are allowed."""

    name = "web"
    categories = [Category.WEB]
    priority = 40

    def applicable(self, ctx: SolveContext) -> float:
        if self._targets(ctx):
            return 0.7
        desc = (ctx.challenge.description or "").lower()
        if any(w in desc for w in ("http", "web", "url", "cookie", "sql injection", "endpoint")):
            return 0.4
        return 0.0

    def solve(self, ctx: SolveContext, params: dict) -> SolverResult:
        try:
            import requests
        except ImportError:
            return SolverResult.nothing("requests not installed")

        targets = self._targets(ctx)
        if not targets:
            return SolverResult.nothing("no URL found in challenge")

        authorized = params.get("authorized", False) or self._has_auth_tag(ctx)
        candidates: list[FlagCandidate] = []
        notes: list[str] = []
        self._visited: set[str] = set()

        for url in targets:
            host = urlparse(url).hostname or ""
            is_local = host in _LOCAL_HOSTS or host.endswith(".local")
            if not (is_local or authorized):
                notes.append(f"SKIPPED {url}: remote target needs explicit authorization "
                             f"(pass authorized=true or add '[authorized]' to hints)")
                continue
            self._fetch_and_scan(ctx, requests, url, candidates, notes)
            # Endpoint discovery on authorized/local targets.
            for ep in self._discover(url):
                self._fetch_and_scan(ctx, requests, ep, candidates, notes)

        candidates = _dedupe(candidates)
        return SolverResult(ok=bool(candidates),
                            summary=f"web: inspected {len(targets)} target(s), {len(candidates)} candidate(s)",
                            candidates=candidates, notes=notes)

    def _fetch_and_scan(self, ctx, requests, url, candidates, notes) -> None:
        if url in self._visited:
            return
        self._visited.add(url)
        try:
            resp = requests.get(url, timeout=min(ctx.settings.command_timeout_s, 20),
                                allow_redirects=True)
        except requests.RequestException as exc:
            notes.append(f"{url}: request failed ({exc})")
            return
        notes.append(f"GET {url} -> {resp.status_code} ({len(resp.content)} bytes)")
        if resp.status_code >= 400:
            return
        candidates.extend(ctx.scan(resp.text, f"web:body[{url}]", 0.85))
        candidates.extend(ctx.scan(str(dict(resp.headers)), f"web:headers[{url}]", 0.8))
        candidates.extend(ctx.scan(str(resp.cookies.get_dict()), f"web:cookies[{url}]", 0.8))
        for comment in re.findall(r"<!--(.*?)-->", resp.text, re.S):
            candidates.extend(ctx.scan(comment, f"web:comment[{url}]", 0.85))
        # robots.txt Disallow entries often point straight at hidden content.
        if url.rstrip("/").endswith("robots.txt"):
            for m in re.finditer(r"(?im)^\s*(?:Disallow|Allow)\s*:\s*(\S+)", resp.text):
                self._fetch_and_scan(ctx, requests, urljoin(url, m.group(1)), candidates, notes)

    def _discover(self, base: str) -> list[str]:
        return [urljoin(base if base.endswith("/") else base + "/", p) for p in _COMMON_PATHS]

    def _targets(self, ctx: SolveContext) -> list[str]:
        text = " ".join(filter(None, [ctx.challenge.description or ""] + ctx.challenge.hints))
        return list(dict.fromkeys(_URL_RE.findall(text)))

    def _has_auth_tag(self, ctx: SolveContext) -> bool:
        return any("[authorized]" in h.lower() for h in ctx.challenge.hints)


def _dedupe(cands):
    seen = {}
    for c in cands:
        if c.value not in seen:
            seen[c.value] = c
    return list(seen.values())
