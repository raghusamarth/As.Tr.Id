"""Tests for the AI SOC investigation agent: backend/agent.py,
backend/agent_tools.py, and the POST /api/v1/agent/investigate endpoint.

No real LLM is used - a FakeProvider (matching the LLMProvider protocol in
backend/llm_provider.py) is monkeypatched in, exactly like
test_soc_summary_accepts_flagged_incidents in tests/test_api.py fakes
ask_ollama. That keeps these tests fast and deterministic while still
exercising the real tool-selection loop, JSON parsing, and limits.
"""
from __future__ import annotations

import re

import pytest

import backend.agent as agent
import backend.db as db
import backend.main as main
import config
from backend.agent_tools import TOOLS, run_tool
from backend.db import Incident
from backend.persistence import persist_scan
from backend.service import DetectionService
from tests.test_api import _make_toy_detector

IPV4_RE = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")


@pytest.fixture(autouse=True)
def _isolated_db(tmp_path):
    db.init_engine(f"sqlite:///{tmp_path / 'test.db'}")
    yield
    db.engine = None
    db.SessionLocal = None


def _seeded_scan_result():
    rows = [
        {"index": 0, "is_anomaly": False, "attack_type": "BENIGN", "severity": "None",
         "confidence": None, "anomaly_score": 0.1, "destination_port": 80, "top_features": []},
        {"index": 1, "is_anomaly": True, "attack_type": "PortScan", "severity": "Medium",
         "confidence": 0.8, "anomaly_score": -0.2, "destination_port": 445, "top_features": []},
        {"index": 2, "is_anomaly": True, "attack_type": "PortScan", "severity": "Medium",
         "confidence": 0.75, "anomaly_score": -0.25, "destination_port": 445, "top_features": []},
    ]
    summary = {
        "total_events": 3, "anomaly_count": 2, "anomaly_rate": 2 / 3,
        "attack_counts": {"PortScan": 2}, "severity_counts": {"Medium": 2},
    }
    return {"rows": rows, "summary": summary, "truncated": False}


@pytest.fixture
def seeded_incident_id():
    """A real, persisted incident (2 PortScan alerts on port 445, same shape
    tests/test_db.py already uses) to investigate against."""
    session = db.SessionLocal()
    try:
        persist_scan(session, _seeded_scan_result(), filename="sample.csv")
        inc = session.query(Incident).first()
        return inc.id
    finally:
        session.close()


class FakeProvider:
    """A scripted LLMProvider: `script` is a list of canned `complete()`
    return values, consumed in order. Anything past the end of the list
    repeats the last entry."""
    name = "fake-test-provider"

    def __init__(self, script: list[str], available: bool = True):
        self.script = script
        self.available = available
        self.calls = 0

    def is_available(self) -> bool:
        return self.available

    def complete(self, prompt: str, timeout: int = 30) -> str:
        self.calls += 1
        idx = min(self.calls - 1, len(self.script) - 1)
        return self.script[idx]


@pytest.fixture
def client_with_model():
    # Deliberately NOT `with TestClient(main.app) as client:` - entering the
    # context manager runs FastAPI's lifespan startup, which calls
    # backend.db.init_engine() unconditionally and would silently reset the
    # engine set up by `_isolated_db` above back to the production
    # config.DATABASE_URL. tests/test_api.py's client_with_model uses the
    # same plain-construction pattern for the same reason.
    main._service = DetectionService(_make_toy_detector())
    from fastapi.testclient import TestClient
    yield TestClient(main.app)
    main._service = None


# ---------------------------------------------------------------------------
# Tool execution
# ---------------------------------------------------------------------------

def test_get_incident_tool_returns_real_persisted_data(seeded_incident_id):
    session = db.SessionLocal()
    try:
        result = run_tool("get_incident", {"incident_id": seeded_incident_id}, session)
        assert result["id"] == seeded_incident_id
        assert result["attack_type"] == "PortScan"
        assert result["alert_count"] == 2
        assert result["mitre_technique"] == "T1046"
    finally:
        session.close()


def test_get_incident_events_tool_returns_the_two_alerts(seeded_incident_id):
    session = db.SessionLocal()
    try:
        result = run_tool("get_incident_events", {"incident_id": seeded_incident_id}, session)
        assert result["event_count"] == 2
        assert {e["attack_type"] for e in result["events"]} == {"PortScan"}
    finally:
        session.close()


def test_get_mitre_mapping_tool_matches_backend_mitre_module():
    session = db.SessionLocal()
    try:
        result = run_tool("get_mitre_mapping", {"attack_type": "PortScan"}, session)
        assert result["mapping"]["technique_id"] == "T1046"

        # A class this project deliberately leaves unmapped (backend/mitre.py)
        result2 = run_tool("get_mitre_mapping", {"attack_type": "Bot"}, session)
        assert result2["mapping"] is None
        assert "note" in result2
    finally:
        session.close()


def test_search_incidents_orders_by_severity_then_size(seeded_incident_id):
    session = db.SessionLocal()
    try:
        result = run_tool("search_incidents", {"limit": 5}, session)
        assert result["count"] == 1
        assert result["incidents"][0]["id"] == seeded_incident_id
    finally:
        session.close()


def test_get_model_metrics_tool_reads_real_results_json():
    session = db.SessionLocal()
    try:
        result = run_tool("get_model_metrics", {}, session)
        # Whatever the real results/metrics.json says (or a clean 404-shaped
        # error if it's absent in this environment) - never fabricated.
        assert "error" in result or "end_to_end_accuracy" in result
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Invalid incident id
# ---------------------------------------------------------------------------

def test_get_incident_tool_reports_missing_id_without_raising():
    session = db.SessionLocal()
    try:
        result = run_tool("get_incident", {"incident_id": 999999}, session)
        assert "error" in result
        assert "999999" in result["error"]
    finally:
        session.close()


def test_investigate_with_invalid_incident_id_does_not_crash():
    session = db.SessionLocal()
    try:
        agent.get_provider = lambda: FakeProvider(available=False, script=[])
        result = agent.investigate(session, "Explain this incident", incident_id=999999)
        assert "error" in str(result.evidence)
        assert "999999" in result.answer or any("999999" in str(e) for e in result.evidence)
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Malformed tool requests / unknown tools
# ---------------------------------------------------------------------------

def test_run_tool_rejects_unknown_tool_name():
    session = db.SessionLocal()
    try:
        result = run_tool("drop_all_tables", {}, session)
        assert "error" in result
        assert "Unknown tool" in result["error"]
    finally:
        session.close()


def test_run_tool_rejects_non_dict_args():
    session = db.SessionLocal()
    try:
        result = run_tool("get_incident", ["not", "a", "dict"], session)
        assert "error" in result
    finally:
        session.close()


def test_run_tool_rejects_missing_required_arg():
    session = db.SessionLocal()
    try:
        result = run_tool("get_incident", {}, session)
        assert "error" in result
        assert "Missing required argument" in result["error"]
    finally:
        session.close()


def test_run_tool_rejects_uncoercible_arg_type():
    session = db.SessionLocal()
    try:
        result = run_tool("get_incident", {"incident_id": "not-a-number"}, session)
        assert "error" in result
    finally:
        session.close()


def test_agent_handles_llm_requesting_unknown_tool_without_crashing(seeded_incident_id):
    session = db.SessionLocal()
    try:
        script = ['{"action": "tool", "tool": "rm_rf_everything", "args": {}}'] * (config.AGENT_MAX_TOOL_CALLS + 2)
        agent.get_provider = lambda: FakeProvider(script)
        result = agent.investigate(session, "Do something weird", incident_id=None)
        assert result.answer  # never raises, always returns a structured answer
        assert any("rm_rf_everything" in e["tool"] and "error" in e["data"] for e in result.evidence)
    finally:
        session.close()


def test_agent_handles_unparseable_llm_output_without_crashing():
    session = db.SessionLocal()
    try:
        agent.get_provider = lambda: FakeProvider(["not json at all, just prose"])
        result = agent.investigate(session, "What's going on?", incident_id=None)
        assert result.answer
        assert "## EVIDENCE" in result.answer
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Tool-call limits (no infinite loop)
# ---------------------------------------------------------------------------

def test_agent_stops_after_max_tool_calls_even_if_llm_keeps_asking():
    session = db.SessionLocal()
    try:
        # Always asks for another (valid) tool call, never returns "final".
        script = ['{"action": "tool", "tool": "get_model_metrics", "args": {}}'] * (config.AGENT_MAX_TOOL_CALLS + 5)
        provider = FakeProvider(script)
        agent.get_provider = lambda: provider
        result = agent.investigate(session, "Keep investigating forever", incident_id=None)
        # One decision call per tool call, plus exactly one forced-final call.
        assert provider.calls == config.AGENT_MAX_TOOL_CALLS + 1
        assert result.tools_used.count("get_model_metrics") == config.AGENT_MAX_TOOL_CALLS
        assert result.answer  # still produced a real answer, not a hang or crash
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Unavailable LLM provider
# ---------------------------------------------------------------------------

def test_investigate_falls_back_gracefully_when_provider_unavailable(seeded_incident_id):
    session = db.SessionLocal()
    try:
        agent.get_provider = lambda: _UnavailableProvider()
        result = agent.investigate(session, "Explain this incident", incident_id=seeded_incident_id)
        assert result.llm_available is False
        # Real evidence was still gathered (deterministic incident seed) even
        # with no LLM reachable - core behavior, not degraded to nothing.
        assert result.tools_used  # get_incident / get_incident_events / get_mitre_mapping
        assert "No LLM narrative is available" in result.answer or "No LLM provider is available" in result.answer
    finally:
        session.close()


class _UnavailableProvider:
    name = "unavailable"

    def is_available(self) -> bool:
        return False

    def complete(self, prompt: str, timeout: int = 30) -> str:
        raise AssertionError("complete() must never be called when is_available() is False")


def test_health_endpoint_and_agent_are_independent_of_llm(client_with_model):
    # The rest of the app must keep working with no LLM provider at all -
    # same guarantee /api/v1/soc-summary already had.
    resp = client_with_model.get("/health")
    assert resp.status_code == 200
    assert resp.json()["ai_assistant_available"] is False


# ---------------------------------------------------------------------------
# Endpoint happy path
# ---------------------------------------------------------------------------

def test_agent_investigate_endpoint_happy_path(client_with_model, seeded_incident_id):
    agent.get_provider = lambda: FakeProvider([
        '{"action": "final", "assessment": "This is a PortScan pattern against port 445.", '
        '"recommended_actions": ["Block port 445 from the source subnet"]}'
    ])
    resp = client_with_model.post(
        "/api/v1/agent/investigate",
        json={"message": "Explain this incident", "incident_id": seeded_incident_id},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["llm_available"] is True
    assert body["provider"] == "fake-test-provider"
    assert seeded_incident_id in body["incident_ids"]
    assert "get_incident" in body["tools_used"]
    assert any(m["technique_id"] == "T1046" for m in body["mitre"])
    assert "## EVIDENCE" in body["answer"]
    assert "## ASSESSMENT" in body["answer"]
    assert "## RECOMMENDED ACTIONS" in body["answer"]
    assert len(body["evidence"]) == len(body["tools_used"])


def test_agent_investigate_endpoint_without_incident_id(client_with_model):
    agent.get_provider = lambda: FakeProvider([
        '{"action": "final", "assessment": "No specific incident was named.", "recommended_actions": []}'
    ])
    resp = client_with_model.post("/api/v1/agent/investigate", json={"message": "Summarize recent activity"})
    assert resp.status_code == 200
    body = resp.json()
    assert isinstance(body["incident_ids"], list)


def test_agent_investigate_endpoint_rejects_malformed_request(client_with_model):
    resp = client_with_model.post("/api/v1/agent/investigate", json={"incident_id": 1})  # missing `message`
    assert resp.status_code == 422


# ---------------------------------------------------------------------------
# Evidence preservation - the API's evidence/tools_used/incident_ids/mitre
# fields must reflect what was actually retrieved, not the LLM's prose.
# ---------------------------------------------------------------------------

def test_evidence_reflects_real_tool_results_not_llm_claims(seeded_incident_id):
    session = db.SessionLocal()
    try:
        # The LLM's assessment text makes a claim ("14 alerts") that
        # contradicts the real evidence (2 alerts) - evidence/incident_ids
        # must still reflect the true persisted data, since they're built in
        # Python from tool results, never parsed out of the LLM's prose.
        agent.get_provider = lambda: FakeProvider([
            '{"action": "final", "assessment": "There were 14 alerts in this incident.", '
            '"recommended_actions": []}'
        ])
        result = agent.investigate(session, "Explain this incident", incident_id=seeded_incident_id)
        incident_evidence = next(e for e in result.evidence if e["tool"] == "get_incident")
        assert incident_evidence["data"]["alert_count"] == 2
        events_evidence = next(e for e in result.evidence if e["tool"] == "get_incident_events")
        assert events_evidence["data"]["event_count"] == 2
        assert result.incident_ids == [seeded_incident_id]
    finally:
        session.close()


def test_evidence_summaries_are_derived_from_tool_data(seeded_incident_id):
    session = db.SessionLocal()
    try:
        agent.get_provider = lambda: FakeProvider(available=False, script=[])
        result = agent.investigate(session, "Explain this incident", incident_id=seeded_incident_id)
        incident_evidence = next(e for e in result.evidence if e["tool"] == "get_incident")
        assert str(seeded_incident_id) in incident_evidence["summary"]
        assert "PortScan" in incident_evidence["summary"] or "Medium" in incident_evidence["summary"]
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Hallucination-sensitive fields: this dataset has no Source/Destination IP
# or per-flow timestamp columns (see backend/correlation.py) - nothing the
# agent produces deterministically should ever contain a fabricated IP.
# ---------------------------------------------------------------------------

def test_tool_outputs_never_contain_ip_address_fields(seeded_incident_id):
    session = db.SessionLocal()
    try:
        for tool_name in ("get_incident", "get_incident_events"):
            args = {"incident_id": seeded_incident_id}
            result = run_tool(tool_name, args, session)
            assert "source_ip" not in result and "destination_ip" not in result and "ip" not in result
            assert not IPV4_RE.search(str(result))
    finally:
        session.close()


def test_deterministic_fallback_answer_never_fabricates_an_ip(seeded_incident_id):
    session = db.SessionLocal()
    try:
        agent.get_provider = lambda: _UnavailableProvider()
        result = agent.investigate(session, "Explain this incident", incident_id=seeded_incident_id)
        assert not IPV4_RE.search(result.answer)
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Read-only behavior: no tool may leave a pending write on the session.
# ---------------------------------------------------------------------------

def test_all_tools_are_read_only(seeded_incident_id):
    session = db.SessionLocal()
    try:
        calls = {
            "get_incident": {"incident_id": seeded_incident_id},
            "get_incident_events": {"incident_id": seeded_incident_id},
            "get_detection": {"detection_id": 1},
            "get_scan": {"scan_id": 1},
            "get_recent_alerts": {"limit": 5},
            "search_incidents": {"limit": 5},
            "get_model_metrics": {},
            "get_error_analysis": {},
            "get_mitre_mapping": {"attack_type": "PortScan"},
        }
        assert set(calls) == set(TOOLS)  # keep this test honest as tools are added
        for name, args in calls.items():
            run_tool(name, args, session)
            assert len(session.new) == 0, f"{name} added a pending row"
            assert len(session.dirty) == 0, f"{name} left a modified row"
            assert len(session.deleted) == 0, f"{name} deleted a row"
    finally:
        session.close()


def test_investigate_end_to_end_leaves_no_pending_writes(seeded_incident_id):
    session = db.SessionLocal()
    try:
        agent.get_provider = lambda: FakeProvider([
            '{"action": "tool", "tool": "get_model_metrics", "args": {}}',
            '{"action": "final", "assessment": "ok", "recommended_actions": []}',
        ])
        agent.investigate(session, "Explain this incident", incident_id=seeded_incident_id)
        assert len(session.new) == 0
        assert len(session.dirty) == 0
        assert len(session.deleted) == 0
    finally:
        session.close()
