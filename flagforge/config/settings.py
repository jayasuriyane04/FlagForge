from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path


def config_path() -> Path:
    base = os.environ.get("FLAGFORGE_HOME")
    root = Path(base) if base else Path.home() / ".flagforge"
    return root / "config.json"


def sessions_dir() -> Path:
    base = os.environ.get("FLAGFORGE_HOME")
    root = Path(base) if base else Path.home() / ".flagforge"
    return root / "sessions"


@dataclass
class Settings:
    # --- agent loop budgets ---
    max_steps: int = 25
    command_timeout_s: int = 60
    max_llm_calls: int = 20
    max_llm_tokens: int = 60_000
    retry_limit: int = 2

    # --- flag handling ---
    default_flag_format: str | None = None

    # --- LLM (optional, provider independent, OpenAI-compatible) ---
    llm_enabled: bool = False
    llm_base_url: str = "http://localhost:11434/v1"   # e.g. Ollama default
    llm_model: str = "qwen2.5"
    llm_api_key: str = ""                              # read from env if blank
    llm_temperature: float = 0.2

    # --- sandbox ---
    sandbox_mode: str = "auto"      # auto | docker | subprocess | off
    docker_image: str = "flagforge/sandbox:latest"
    network: bool = False           # allow network in sandbox by default: no
    mem_limit: str = "512m"
    cpu_limit: str = "1.0"

    # --- misc ---
    wordlists: list[str] = field(default_factory=list)

    # ------------------------------------------------------------------
    @classmethod
    def load(cls) -> "Settings":
        data: dict = {}
        p = config_path()
        if p.exists():
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                data = {}
        known = {f.name for f in fields(cls)}
        settings = cls(**{k: v for k, v in data.items() if k in known})
        settings._apply_env()
        return settings

    def _apply_env(self) -> None:
        env = os.environ
        if "FLAGFORGE_FLAG_FORMAT" in env:
            self.default_flag_format = env["FLAGFORGE_FLAG_FORMAT"]
        if "FLAGFORGE_MAX_STEPS" in env:
            self.max_steps = int(env["FLAGFORGE_MAX_STEPS"])
        if "FLAGFORGE_TIMEOUT" in env:
            self.command_timeout_s = int(env["FLAGFORGE_TIMEOUT"])
        if "FLAGFORGE_SANDBOX" in env:
            self.sandbox_mode = env["FLAGFORGE_SANDBOX"]
        # LLM: standard OpenAI-compatible env vars are respected.
        if env.get("FLAGFORGE_LLM", "").lower() in {"1", "true", "yes", "on"}:
            self.llm_enabled = True
        self.llm_base_url = env.get("FLAGFORGE_LLM_BASE_URL", env.get("OPENAI_BASE_URL", self.llm_base_url))
        self.llm_model = env.get("FLAGFORGE_LLM_MODEL", self.llm_model)
        key = env.get("FLAGFORGE_LLM_API_KEY") or env.get("OPENAI_API_KEY")
        if key:
            self.llm_api_key = key

    def save(self) -> Path:
        p = config_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        # Never persist the API key to disk; it stays in the environment.
        data = asdict(self)
        data.pop("llm_api_key", None)
        p.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return p


def load_settings() -> Settings:
    return Settings.load()
