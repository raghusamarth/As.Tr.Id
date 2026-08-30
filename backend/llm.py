"""
AI SOC Assistant - analyst-assistance layer only.

This module NEVER makes the detection decision. It takes a detection summary
that has already been computed by ml.inference.detector (via DetectionService)
and asks a local Ollama model to write a short human-readable report about it.
If Ollama is unreachable, callers get an explicit "[LLM unavailable: ...]"
string back instead of a crash - the rest of the app (detection, scanning)
works with or without Ollama running.

Moved here from streamlit_app.py so both the (now-removed) Streamlit UI and
the FastAPI-served frontend can share one implementation.
"""
from __future__ import annotations

import logging

import requests

import config

logger = logging.getLogger(__name__)


def ask_ollama(prompt: str, model: str | None = None, timeout: int = 120) -> str:
    """Ask the local Ollama model for a SOC analyst summary.

    Purely explanatory - the actual anomaly/attack-type decision already
    happened in Detector before this is ever called.
    """
    model = model or config.OLLAMA_MODEL
    try:
        res = requests.post(
            f"{config.OLLAMA_HOST}/api/generate",
            json={"model": model, "prompt": prompt, "stream": False},
            timeout=timeout,
        )
        res.raise_for_status()
        return res.json().get("response", "")
    except Exception as e:
        logger.warning("Ollama request failed: %s", e)
        return f"[LLM unavailable: {e}]"


def build_soc_prompt(summary: dict) -> str:
    summary_text = f"""
Total events: {summary.get('total_events')}
Total anomalies: {summary.get('anomaly_count')}
Anomaly rate: {summary.get('anomaly_rate', 0) * 100:.2f}%

Attack counts: {summary.get('attack_counts', {})}
Severity counts: {summary.get('severity_counts', {})}
"""
    return f"""You are an AI SOC Analyst. Given the intrusion detection summary below, write:
1) A short situational report (3-5 lines).
2) 3 immediate mitigation actions the SOC team should consider.
3) One suggestion for how to tune IDS rules or network config.

Summary:
{summary_text}
"""
