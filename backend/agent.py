"""
AI SOC investigation agent - a controlled, read-only, tool-using loop on top
of the ML detection pipeline that already ran (see ml/inference/detector.py)
and the incidents it already produced (see backend/correlation.py).

CORE PRINCIPLE, enforced structurally, not just by prompt wording:
  - The ML pipeline is the source of truth. This module never touches a
    detection result, attack classification, or severity - it only reads
    them (via backend/agent_tools.py, which is read-only by construction:
    every tool is a plain SELECT-shaped function, and TOOLS is a closed
    whitelist - see that module).
  - The "Evidence" section of every answer is built entirely from actual
    tool results, in Python, never from LLM text. Only the "Assessment" and
    "Recommended actions" sections are LLM-authored - and are explicitly
    labeled as interpretation, not fact. If the LLM is unavailable, those
    two sections fall back to a plain, honest note instead of inventing an
    assessment - the Evidence section is unaffected either way.

Loop shape:
  user question -> (optional deterministic evidence seed) -> agent picks a
  read-only tool via the configured LLMProvider -> tool result appended as
  evidence -> repeat, bounded by config.AGENT_MAX_TOOL_CALLS -> forced final
  synthesis -> structured AgentResult.

Safety: the agent can only ever call backend.agent_tools.run_tool(), which
validates every tool name/argument against a whitelist before touching the
database. There is no code path here that runs shell commands, arbitrary
SQL, or file writes, and nothing in backend/agent_tools.py calls
db.add/db.commit/db.delete.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

import config
from backend.agent_tools import TOOLS, run_tool
from backend.llm_provider import LLMProvider, get_provider

logger = logging.getLogger(__name__)


@dataclass
class AgentResult:
    answer: str
    evidence: list[dict[str, Any]]
    tools_used: list[str]
    incident_ids: list[int]
    mitre: list[dict[str, Any]]
    provider: str
    llm_available: bool


# ---------------------------------------------------------------------------
# Deterministic evidence seeding - runs before the LLM is ever consulted, so
# the obvious answer for a named incident (or a keyword-matched pre-built
# question) is always gathered, even if no LLM provider is reachable at all.
# ---------------------------------------------------------------------------

_KEYWORD_TOOL_HINTS: list[tuple[tuple[str, ...], str, dict]] = [
    (("highest-risk", "highest risk", "most suspicious", "riskiest", "most severe"),
     "search_incidents", {"limit": 1}),
    (("model performance", "how confident", "model confidence", "model accuracy", "how good is the model"),
     "get_model_metrics", {}),
    (("attack distribution", "attack types", "which attack", "most frequently", "most common attack"),
     "search_incidents", {"limit": 10}),
    (("recent activity", "summarize recent", "recent alerts", "recent attack"),
     "get_recent_alerts", {"limit": 10}),
    (("struggles", "worst recall", "confused", "error analysis", "false positive rate"),
     "get_error_analysis", {}),
]


def _invoke(db: Session, tool_name: str, args: dict, evidence: list[dict], tools_used: list[str]) -> dict:
    result = run_tool(tool_name, args, db)
    evidence.append({
        "tool": tool_name,
        "args": args,
        "data": result,
        "summary": _describe_tool_call(tool_name, result),
    })
    tools_used.append(tool_name)
    return result


def _seed_from_keywords(db: Session, message: str, evidence: list[dict], tools_used: list[str]) -> None:
    msg = message.lower()
    called: set[str] = set()
    for keywords, tool_name, args in _KEYWORD_TOOL_HINTS:
        if tool_name in called or len(called) >= 2:
            continue
        if any(k in msg for k in keywords):
            _invoke(db, tool_name, args, evidence, tools_used)
            called.add(tool_name)


def _seed_evidence(db: Session, message: str, incident_id: int | None,
                    evidence: list[dict], tools_used: list[str]) -> None:
    if incident_id is not None:
        inc = _invoke(db, "get_incident", {"incident_id": incident_id}, evidence, tools_used)
        _invoke(db, "get_incident_events", {"incident_id": incident_id}, evidence, tools_used)
        if isinstance(inc, dict) and inc.get("attack_type"):
            _invoke(db, "get_mitre_mapping", {"attack_type": inc["attack_type"]}, evidence, tools_used)
    else:
        _seed_from_keywords(db, message, evidence, tools_used)


# ---------------------------------------------------------------------------
# Human-readable evidence-trail lines - "the actual evidence returned by the
# system", not hidden chain-of-thought. See README "AI SOC Investigation
# Agent" for the transparency rationale.
# ---------------------------------------------------------------------------

def _describe_tool_call(tool_name: str, result: dict) -> str:
    if isinstance(result, dict) and result.get("error"):
        return f"{tool_name} failed: {result['error']}"
    if tool_name == "get_incident":
        return f"Retrieved Incident #{result.get('id')}: {result.get('title')} (severity {result.get('severity')})"
    if tool_name == "get_incident_events":
        return f"Inspected {result.get('event_count', 0)} event(s) for Incident #{result.get('incident_id')}"
    if tool_name == "get_detection":
        return f"Retrieved Detection #{result.get('id')}: {result.get('attack_type')} (confidence {result.get('confidence')})"
    if tool_name == "get_scan":
        return f"Retrieved Scan #{result.get('id')}: {result.get('total_events')} events, {result.get('anomaly_count')} anomalies"
    if tool_name == "get_recent_alerts":
        return f"Retrieved {result.get('count', 0)} recent alert(s)"
    if tool_name == "search_incidents":
        return f"Searched incidents, found {result.get('count', 0)} matching"
    if tool_name == "get_model_metrics":
        acc = result.get("end_to_end_accuracy")
        return f"Checked model metrics (end-to-end accuracy {acc:.3f})" if acc is not None else "Checked model metrics"
    if tool_name == "get_error_analysis":
        return "Checked model error analysis"
    if tool_name == "get_mitre_mapping":
        mapping = result.get("mapping")
        tail = f" ({mapping['technique_id']})" if mapping else " (no mapping available for this class)"
        return f"Retrieved MITRE mapping for {result.get('attack_type')}" + tail
    return f"Called {tool_name}"


# ---------------------------------------------------------------------------
# The bounded tool-selection loop. Only runs when an LLMProvider is
# reachable; returns None (never raises) if the provider misbehaves so the
# caller can fall back to a deterministic, evidence-only answer.
# ---------------------------------------------------------------------------

def _tool_catalog_text() -> str:
    lines = []
    for name, spec in TOOLS.items():
        params = ", ".join(f"{p}{'*' if p in spec.required else ''}" for p in spec.params) or "none"
        lines.append(f"- {name}({params}): {spec.description}")
    return "\n".join(lines)


def _evidence_text(evidence: list[dict], max_chars: int) -> str:
    if not evidence:
        return "(none yet)"
    parts = [f"[{i}] {item['tool']}({item['args']}) -> {json.dumps(item['data'], default=str)[:800]}"
             for i, item in enumerate(evidence, 1)]
    return "\n".join(parts)[:max_chars]


_AGENT_FRAMING = (
    "You are the As.Tr.Id AI SOC investigation agent. A network intrusion detection pipeline "
    "(IsolationForest anomaly gate -> RandomForest attack classifier) has already made every "
    "detection decision shown in the evidence below - those decisions are final; you never "
    "override them, change a severity, or invent evidence. Only use facts present in the "
    "evidence. Never invent IP addresses, timestamps, hostnames, or any field not shown there "
    "- if the evidence doesn't cover what the analyst asked, say so plainly instead of guessing."
)


def _build_decision_prompt(message: str, incident_id: int | None, evidence: list[dict]) -> str:
    incident_line = f"Incident in focus: #{incident_id}\n" if incident_id is not None else ""
    return f"""{_AGENT_FRAMING}

You may call ONE read-only tool per step to gather more evidence, or give a final answer once you have enough. Available tools:
{_tool_catalog_text()}

Respond with ONLY one JSON object, no other text, matching exactly one of these two shapes:
{{"action": "tool", "tool": "<tool_name>", "args": {{...}}}}
{{"action": "final", "assessment": "<your interpretation of the evidence, 2-5 sentences>", "recommended_actions": ["<action 1>", "<action 2>"]}}

Analyst's question: {message}
{incident_line}
Evidence gathered so far:
{_evidence_text(evidence, config.AGENT_MAX_CONTEXT_CHARS)}

Respond now with exactly one JSON object.
"""


def _build_forced_final_prompt(message: str, incident_id: int | None, evidence: list[dict]) -> str:
    incident_line = f"Incident in focus: #{incident_id}\n" if incident_id is not None else ""
    return f"""{_AGENT_FRAMING}

You have used up your available tool calls. Give your final answer NOW using ONLY the evidence below - do not request any more tools.

Analyst's question: {message}
{incident_line}
Evidence:
{_evidence_text(evidence, config.AGENT_MAX_CONTEXT_CHARS)}

Respond with ONLY a JSON object: {{"assessment": "<2-5 sentences>", "recommended_actions": ["<action 1>", "<action 2>"]}}
"""


def _extract_json_object(text: str) -> dict | None:
    """Best-effort extraction of the first balanced {...} block in `text`.
    Local models routinely wrap JSON in prose or code fences; this tolerates
    that without ever eval()-ing anything - it's a brace-matching scan plus
    json.loads, nothing else."""
    if not text:
        return None
    start = text.find("{")
    if start == -1:
        return None
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                try:
                    parsed = json.loads(text[start:i + 1])
                except (json.JSONDecodeError, ValueError):
                    return None
                return parsed if isinstance(parsed, dict) else None
    return None


def _parsed_to_narrative(parsed: dict) -> tuple[str, str]:
    assessment = str(parsed.get("assessment") or "").strip() or "No assessment was generated."
    actions = parsed.get("recommended_actions") or []
    if isinstance(actions, str):
        actions = [actions]
    if not isinstance(actions, list):
        actions = []
    actions = [str(a).strip() for a in actions if str(a).strip()]
    actions_text = "\n".join(f"{i}. {a}" for i, a in enumerate(actions, 1)) if actions else \
        "No specific actions were recommended - the evidence may be too limited to act on yet."
    return assessment, actions_text


def _run_agent_loop(
    db: Session, provider: LLMProvider, message: str, incident_id: int | None,
    evidence: list[dict], tools_used: list[str],
) -> tuple[str, str] | None:
    max_calls = max(0, config.AGENT_MAX_TOOL_CALLS)
    calls_made = 0
    parse_failures = 0

    while calls_made < max_calls:
        prompt = _build_decision_prompt(message, incident_id, evidence)
        try:
            raw = provider.complete(prompt, timeout=config.AGENT_TIMEOUT_SECONDS)
        except Exception as e:
            logger.warning("Agent provider call failed: %s", e)
            return None
        if raw.startswith("[LLM unavailable"):
            return None

        parsed = _extract_json_object(raw)
        if parsed is None:
            parse_failures += 1
            if parse_failures >= 2:
                break
            continue

        action = parsed.get("action")
        if action == "final":
            return _parsed_to_narrative(parsed)
        if action == "tool":
            tool_name = parsed.get("tool")
            args = parsed.get("args")
            if not isinstance(args, dict):
                args = {}
            if not isinstance(tool_name, str):
                parse_failures += 1
                if parse_failures >= 2:
                    break
                continue
            _invoke(db, tool_name, args, evidence, tools_used)  # unknown/bad tools -> {"error": ...} evidence
            calls_made += 1
            continue

        # Any other/malformed shape counts as a wasted turn, not a crash.
        parse_failures += 1
        if parse_failures >= 2:
            break

    # Forced final synthesis - the loop above always terminates (bounded by
    # max_calls and parse_failures), and whatever evidence exists at this
    # point is what the model must answer from.
    try:
        raw = provider.complete(
            _build_forced_final_prompt(message, incident_id, evidence),
            timeout=config.AGENT_TIMEOUT_SECONDS,
        )
    except Exception as e:
        logger.warning("Agent forced-final call failed: %s", e)
        return None
    if raw.startswith("[LLM unavailable"):
        return None
    parsed = _extract_json_object(raw)
    if parsed is not None:
        return _parsed_to_narrative(parsed)
    return None


# ---------------------------------------------------------------------------
# Deterministic fallback - used whenever no LLM narrative was produced
# (provider unreachable, or the loop above gave up). The Evidence section is
# unaffected either way; only these two sections degrade.
# ---------------------------------------------------------------------------

def _deterministic_fallback(evidence: list[dict]) -> tuple[str, str]:
    if not evidence:
        return (
            "No LLM provider is available right now, and this question didn't match a specific "
            "incident or a recognized topic, so no evidence was retrieved either.",
            "Ask about a specific incident (e.g. \"Explain incident #12\"), or start a local LLM "
            "provider (e.g. `ollama serve`) for open-ended questions.",
        )
    n = len(evidence)
    were_was = "were" if n != 1 else "was"
    return (
        f"No LLM narrative is available right now (the configured provider is unreachable), but "
        f"{n} piece{'s' if n != 1 else ''} of real evidence {were_was} retrieved from As.Tr.Id - see "
        f"the Evidence section above; nothing below is inferred.",
        "Review the evidence above directly, or start a local LLM provider "
        "(e.g. `ollama serve`, matching config.OLLAMA_HOST/OLLAMA_MODEL) to get a synthesized assessment.",
    )


# ---------------------------------------------------------------------------
# Evidence -> incident_ids / mitre extraction (for the structured API
# fields) and the final section-formatted answer text.
# ---------------------------------------------------------------------------

def _collect_incident_ids(evidence: list[dict]) -> list[int]:
    ids: set[int] = set()
    for item in evidence:
        data = item.get("data") or {}
        tool = item["tool"]
        if tool == "get_incident" and isinstance(data.get("id"), int):
            ids.add(data["id"])
        elif tool == "get_incident_events" and isinstance(data.get("incident_id"), int):
            ids.add(data["incident_id"])
        elif tool == "search_incidents":
            for inc in data.get("incidents", []):
                if isinstance(inc.get("id"), int):
                    ids.add(inc["id"])
    return sorted(ids)


def _collect_mitre(evidence: list[dict]) -> list[dict]:
    """De-duplicated by (attack_type, technique_id). An explicit
    get_mitre_mapping call always wins over an incident's embedded
    mitre_* fields for the same technique, since it carries technique_name
    too - checked in a first pass regardless of call order, so which tool
    happened to run first never determines which (richer or poorer) version
    survives."""
    seen: dict[tuple, dict] = {}
    for item in evidence:
        data = item.get("data") or {}
        if item["tool"] == "get_mitre_mapping" and data.get("mapping"):
            m = data["mapping"]
            key = (data.get("attack_type"), m.get("technique_id"))
            seen[key] = {"attack_type": data.get("attack_type"), **m}
    for item in evidence:
        data = item.get("data") or {}
        if data.get("mitre_technique"):
            key = (data.get("attack_type"), data["mitre_technique"])
            if key not in seen:
                seen[key] = {
                    "attack_type": data.get("attack_type"),
                    "technique_id": data["mitre_technique"],
                    "technique_name": None,
                    "tactic": data.get("mitre_tactic"),
                    "reason": data.get("mitre_reason"),
                }
    return list(seen.values())


def _evidence_section(evidence: list[dict]) -> str:
    if not evidence:
        return "No evidence was retrieved for this question."
    return "\n".join(f"- {item['summary']}" for item in evidence)


def _mitre_section(mitre_items: list[dict]) -> str | None:
    if not mitre_items:
        return None
    lines = [
        f"- Potential mapping: {m['technique_id']}"
        + (f" ({m['technique_name']})" if m.get("technique_name") else "")
        + f", tactic {m.get('tactic')} - {m.get('reason')}"
        for m in mitre_items
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Public entry point.
# ---------------------------------------------------------------------------

def investigate(db: Session, message: str, incident_id: int | None = None) -> AgentResult:
    provider = get_provider()
    try:
        llm_up = provider.is_available()
    except Exception:
        logger.warning("Provider availability check raised", exc_info=True)
        llm_up = False

    evidence: list[dict] = []
    tools_used: list[str] = []
    _seed_evidence(db, message, incident_id, evidence, tools_used)

    narrative: tuple[str, str] | None = None
    if llm_up:
        try:
            narrative = _run_agent_loop(db, provider, message, incident_id, evidence, tools_used)
        except Exception:
            logger.exception("Agent loop raised unexpectedly")
            narrative = None

    assessment_text, actions_text = narrative if narrative is not None else _deterministic_fallback(evidence)

    mitre_items = _collect_mitre(evidence)
    incident_ids = _collect_incident_ids(evidence)

    sections = [
        f"## EVIDENCE\n{_evidence_section(evidence)}",
        f"## ASSESSMENT\n{assessment_text}",
    ]
    mitre_text = _mitre_section(mitre_items)
    if mitre_text:
        sections.append(f"## MITRE ATT&CK\n{mitre_text}")
    sections.append(f"## RECOMMENDED ACTIONS\n{actions_text}")
    answer = "\n\n".join(sections)

    if len(answer) > config.AGENT_MAX_RESPONSE_CHARS:
        answer = answer[: config.AGENT_MAX_RESPONSE_CHARS].rstrip() + "\n\n[truncated]"

    return AgentResult(
        answer=answer,
        evidence=evidence,
        tools_used=tools_used,
        incident_ids=incident_ids,
        mitre=mitre_items,
        provider=provider.name,
        llm_available=llm_up,
    )
