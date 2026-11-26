from __future__ import annotations

import json
import time
from pathlib import Path

from ..config.settings import sessions_dir


class SessionStore:
    """Persists one JSON report per session under ~/.flagforge/sessions."""

    def __init__(self, root: Path | None = None):
        self.root = root or sessions_dir()
        self.root.mkdir(parents=True, exist_ok=True)

    def save(self, report: dict) -> Path:
        sid = report.get("session_id", "unknown")
        report.setdefault("saved_at", time.time())
        path = self.root / f"{sid}.json"
        path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
        return path

    def load(self, session_id: str) -> dict | None:
        path = self.root / f"{session_id}.json"
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return None

    def list_sessions(self) -> list[dict]:
        out = []
        for p in sorted(self.root.glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                continue
            out.append({
                "session_id": data.get("session_id", p.stem),
                "source": data.get("source", "?"),
                "solved": data.get("solved", False),
                "flag": data.get("flag"),
                "saved_at": data.get("saved_at"),
            })
        return out
