"""Tests for backend/llm.py's prompt construction - the parts that don't
require a real Ollama instance. ask_ollama's network path is exercised
indirectly by test_api.py::test_soc_summary_reports_llm_unavailable_gracefully
(no Ollama runs in CI, so that test asserts the graceful-failure path)."""
from backend.llm import build_soc_prompt


def test_prompt_includes_summary_numbers():
    summary = {
        "total_events": 500,
        "anomaly_count": 42,
        "anomaly_rate": 0.084,
        "attack_counts": {"DDoS": 20, "PortScan": 22},
        "severity_counts": {"Critical": 20, "Medium": 22},
    }
    prompt = build_soc_prompt(summary)
    assert "500" in prompt
    assert "42" in prompt
    assert "DDoS" in prompt
    assert "PortScan" in prompt


def test_prompt_references_flagged_incidents_by_name():
    summary = {"total_events": 10, "anomaly_count": 1, "anomaly_rate": 0.1,
               "attack_counts": {"DDoS": 1}, "severity_counts": {"Critical": 1}}
    incidents = [
        {"index": 7, "attack_type": "DDoS", "severity": "Critical", "confidence": 0.94, "anomaly_score": -0.31},
    ]
    prompt = build_soc_prompt(summary, incidents)
    assert "row 7" in prompt
    assert "DDoS" in prompt
    assert "94%" in prompt
    assert "Critical" in prompt


def test_prompt_handles_no_flagged_incidents():
    summary = {"total_events": 10, "anomaly_count": 0, "anomaly_rate": 0.0,
               "attack_counts": {}, "severity_counts": {}}
    prompt = build_soc_prompt(summary, [])
    assert "No individual incidents were flagged" in prompt


def test_prompt_requests_structured_sections():
    prompt = build_soc_prompt({"total_events": 1, "anomaly_count": 0, "anomaly_rate": 0.0,
                                "attack_counts": {}, "severity_counts": {}})
    for section in ["## EXECUTIVE SUMMARY", "## KEY FINDINGS", "## RECOMMENDED ACTIONS", "## SUGGESTED IDS TUNING"]:
        assert section in prompt
