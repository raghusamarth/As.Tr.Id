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


def build_soc_prompt(summary: dict, flagged_incidents: list[dict] | None = None) -> str:
    """Build a prompt for a full incident report, not just a short blurb.

    `summary` is the aggregate ScanSummary (counts only). `flagged_incidents`
    is a small, already-selected list of the most severe individual
    detections (see frontend/app.js `pickFlaggedIncidents`) - passing actual
    events, not just totals, is what lets the model reference specific
    findings ("incident #1: DDoS, Critical, 94% confidence") instead of
    vaguely restating the counts. The model still never sees raw flow
    features and makes no detection decision - it only narrates a decision
    Detector already made.
    """
    flagged_incidents = flagged_incidents or []

    summary_text = f"""Total events scanned: {summary.get('total_events')}
Flagged as anomalous: {summary.get('anomaly_count')} ({summary.get('anomaly_rate', 0) * 100:.1f}%)
Attack type breakdown: {summary.get('attack_counts', {})}
Severity breakdown: {summary.get('severity_counts', {})}"""

    if flagged_incidents:
        lines = []
        for i, inc in enumerate(flagged_incidents, start=1):
            conf = inc.get("confidence")
            conf_str = f"{conf * 100:.0f}% confidence" if conf is not None else "confidence n/a"
            lines.append(
                f"  {i}. row {inc.get('index')}: {inc.get('attack_type')} "
                f"[{inc.get('severity')}] - {conf_str}, anomaly score {inc.get('anomaly_score'):.3f}"
            )
        incidents_text = "Highest-priority individual detections (most severe first):\n" + "\n".join(lines)
    else:
        incidents_text = "No individual incidents were flagged (all scanned traffic was classified as benign)."

    return f"""You are an AI SOC (Security Operations Center) analyst assistant. A network intrusion detection pipeline (IsolationForest anomaly gate -> RandomForest attack classifier) has already scanned a batch of traffic and made its detection decisions - those decisions are final and not yours to make or second-guess. Your job is only to write a clear incident report explaining what was found, using ONLY the data below. Do not invent IP addresses, timestamps, hostnames, or details not present in the data.

SCAN SUMMARY:
{summary_text}

{incidents_text}

Write an incident report with exactly these sections, each on its own line starting with "## ":

## EXECUTIVE SUMMARY
3-4 sentences: what was scanned, the overall anomaly rate, and the headline risk level (Low/Medium/High/Critical) with one sentence of justification.

## KEY FINDINGS
A numbered list covering the flagged incidents above (reference them by attack type and severity) and any notable patterns in the attack-type or severity breakdown. If nothing was flagged, say so plainly.

## RECOMMENDED ACTIONS
3-5 concrete, prioritized actions a SOC team should take right now, ordered most urgent first.

## SUGGESTED IDS TUNING
1-2 sentences on how the detection rules or thresholds could be adjusted based on what this scan showed, if anything stands out.

Keep the whole report under 350 words. Do not repeat the raw summary numbers verbatim - synthesize them.
"""
