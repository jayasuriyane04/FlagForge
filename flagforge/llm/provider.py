from __future__ import annotations

from ..config import Settings
from ..utils.logging import get_logger

log = get_logger("llm")


class LLMClient:
    """Thin client for any OpenAI-compatible /chat/completions endpoint
    (OpenAI, Ollama, vLLM, LM Studio, etc.). Entirely optional: FlagForge
    solves deterministic challenges without it.

    Enforces call and token budgets so an agent loop cannot run away.
    """

    def __init__(self, settings: Settings):
        self.s = settings
        self.calls = 0
        self.tokens = 0

    @property
    def available(self) -> bool:
        return self.s.llm_enabled

    def _budget_ok(self) -> bool:
        return self.calls < self.s.max_llm_calls and self.tokens < self.s.max_llm_tokens

    def complete(self, prompt: str, system: str | None = None, max_tokens: int = 256) -> str | None:
        if not self.available or not self._budget_ok():
            return None
        try:
            import requests
        except ImportError:
            return None
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        headers = {"Content-Type": "application/json"}
        if self.s.llm_api_key:
            headers["Authorization"] = f"Bearer {self.s.llm_api_key}"
        payload = {
            "model": self.s.llm_model,
            "messages": messages,
            "temperature": self.s.llm_temperature,
            "max_tokens": max_tokens,
        }
        url = self.s.llm_base_url.rstrip("/") + "/chat/completions"
        try:
            resp = requests.post(url, json=payload, headers=headers, timeout=60)
            resp.raise_for_status()
            data = resp.json()
        except Exception as exc:
            log.warning("LLM call failed: %s", exc)
            return None
        self.calls += 1
        usage = data.get("usage", {})
        self.tokens += int(usage.get("total_tokens", max_tokens))
        try:
            return data["choices"][0]["message"]["content"]
        except (KeyError, IndexError):
            return None


def build_llm(settings: Settings) -> LLMClient | None:
    """Return an LLMClient only when the user has enabled it."""
    if not settings.llm_enabled:
        return None
    return LLMClient(settings)
