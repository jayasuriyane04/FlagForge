"""Provider-independent LLM interface (optional)."""

from .provider import LLMClient, build_llm

__all__ = ["LLMClient", "build_llm"]
