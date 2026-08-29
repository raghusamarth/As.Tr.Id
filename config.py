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

DATABASE_URL: str = os.environ.get("DATABASE_URL", f"sqlite:///{BASE_DIR / 'astrid.db'}")

ENVIRONMENT: str = os.environ.get("ENVIRONMENT", "development")
LOG_LEVEL: str = os.environ.get("LOG_LEVEL", "INFO")
