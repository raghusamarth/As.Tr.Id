"""
LLM provider abstraction for the AI SOC investigation agent.

backend/agent.py (the agent loop) never talks to Ollama directly - it only
ever calls the LLMProvider interface below. Today OllamaProvider is the only
implementation, and it wraps backend.llm.ask_ollama unchanged, so
/api/v1/soc-summary keeps behaving exactly as it did before this module
existed. Swapping in a different backend later (a hosted API, a different
local runtime) means adding one class here and pointing config.LLM_PROVIDER
at it - the agent loop itself never changes.

If no provider is configured/reachable, callers get is_available() == False
and must degrade gracefully (see backend/agent.py's deterministic fallback)
- exactly the same contract backend.llm.ask_ollama already has via its
"[LLM unavailable: ...]" string, just formalized as an interface.
"""
from __future__ import annotations

import logging
from typing import Protocol

import requests

import config
from backend.llm import ask_ollama

logger = logging.getLogger(__name__)


class LLMProvider(Protocol):
    """Minimal interface backend/agent.py programs against. A provider never
    needs to expose anything about the underlying model beyond this - the
    agent loop's prompts and tool-calling logic are provider-agnostic."""

    name: str

    def complete(self, prompt: str, timeout: int = 30) -> str:
        """Return the model's raw text completion for `prompt`. Must never
        raise for a routine failure (unreachable host, timeout) - return an
        error-shaped string instead, mirroring ask_ollama's
        "[LLM unavailable: ...]" convention, so callers can treat any
        returned string uniformly."""
        ...

    def is_available(self) -> bool:
        """Cheap, short-timeout reachability check - used by /health-style
        checks and to decide whether to attempt the agent loop at all."""
        ...


class OllamaProvider:
    """Wraps the existing backend.llm.ask_ollama - same OLLAMA_HOST/
    OLLAMA_MODEL config, same graceful degradation. No new HTTP logic."""

    name = "ollama"

    def complete(self, prompt: str, timeout: int = 30) -> str:
        return ask_ollama(prompt, timeout=timeout)

    def is_available(self) -> bool:
        try:
            resp = requests.get(f"{config.OLLAMA_HOST}/api/tags", timeout=0.5)
            return resp.status_code == 200
        except requests.RequestException:
            return False


def get_provider() -> LLMProvider:
    """Factory driven by config.LLM_PROVIDER (default "ollama"). Only Ollama
    is implemented today, matching the rest of the project's local-first, no
    cloud-dependency design - but backend/agent.py imports only this
    function, never OllamaProvider directly, so adding a second provider is
    additive here and requires no change to the agent loop."""
    provider = (config.LLM_PROVIDER or "ollama").strip().lower()
    if provider == "ollama":
        return OllamaProvider()
    raise ValueError(
        f"Unknown LLM_PROVIDER: {provider!r}. Only 'ollama' is implemented; "
        f"add a new LLMProvider class in backend/llm_provider.py to support another."
    )
