"""
Centralized configuration, read from environment variables (with sane local
defaults) instead of hard-coded paths.

The original streamlit_app.py had:
    MODEL_PATH = r"D:\\Projects\\As.Tr.Id\\network_ids_models.pkl"
which only works on one specific Windows machine. Nothing here should ever
hard-code an absolute path again - see .env.example for the variables this
reads.
"""
from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def _get_path(env_var: str, default: str) -> Path:
    return Path(os.environ.get(env_var, str(BASE_DIR / default)))


MODEL_PATH: Path = _get_path("MODEL_PATH", "ml/models/network_ids_model.pkl")
DATA_DIR: Path = _get_path("DATA_DIR", "data")
RESULTS_DIR: Path = _get_path("RESULTS_DIR", "results")

OLLAMA_HOST: str = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
OLLAMA_MODEL: str = os.environ.get("OLLAMA_MODEL", "llama3.2")

# Which backend/llm_provider.LLMProvider the AI SOC agent (backend/agent.py)
# uses. Only "ollama" is implemented - see backend/llm_provider.py - but the
# agent loop itself only ever calls the LLMProvider interface, never Ollama
# directly, so a future provider is a config change plus one new class here.
LLM_PROVIDER: str = os.environ.get("LLM_PROVIDER", "ollama")

# Bounds on the AI SOC agent's investigation loop (backend/agent.py) - all
# read-only tool calls, but still bounded so a stuck/adversarial model can't
# loop forever or blow up the prompt sent to it.
AGENT_MAX_TOOL_CALLS: int = int(os.environ.get("AGENT_MAX_TOOL_CALLS", "4"))
AGENT_MAX_CONTEXT_CHARS: int = int(os.environ.get("AGENT_MAX_CONTEXT_CHARS", "6000"))
AGENT_MAX_RESPONSE_CHARS: int = int(os.environ.get("AGENT_MAX_RESPONSE_CHARS", "2000"))
AGENT_TIMEOUT_SECONDS: int = int(os.environ.get("AGENT_TIMEOUT_SECONDS", "30"))

DATABASE_URL: str = os.environ.get("DATABASE_URL", f"sqlite:///{BASE_DIR / 'astrid.db'}")

ENVIRONMENT: str = os.environ.get("ENVIRONMENT", "development")
LOG_LEVEL: str = os.environ.get("LOG_LEVEL", "INFO")

# /api/v1/scan reads the whole upload into memory before the MAX_SCAN_ROWS
# row cap (in backend/service.py) ever applies - max_rows only bounds how
# many parsed rows get scanned, not how many bytes get uploaded/parsed. So
# this byte-size ceiling has to be sized for the actual files a user
# uploads, not for a pre-trimmed subset: a full CICIDS2017 day-file is
# 50-225MB for 150k-500k+ rows. 300MB covers that with headroom while still
# blocking a genuinely oversized/malicious upload (e.g. multi-GB).
MAX_UPLOAD_BYTES: int = int(os.environ.get("MAX_UPLOAD_BYTES", str(300 * 1024 * 1024)))
