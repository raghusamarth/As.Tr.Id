"""Tests for backend/correlation.py - pure functions, no DB or API needed."""
from backend.correlation import correlate_alerts, incident_severity


def _alert(attack_type="PortScan", severity="Medium", destination_port=445, confidence=0.9, anomaly_score=-0.3):
    return {
        "attack_type": attack_type, "severity": severity, "destination_port": destination_port,
        "confidence": confidence, "anomaly_score": anomaly_score,
    }


def test_incident_severity_is_worst_alert_severity():
    assert incident_severity(["Low", "Medium", "High"]) == "High"
    assert incident_severity(["Medium"]) == "Medium"
    assert incident_severity([]) == "None"


def test_incident_severity_escalates_with_alert_count():
    # 4 Medium alerts: below the escalation threshold, stays Medium.
    assert incident_severity(["Medium"] * 4) == "Medium"
    # 5+ Medium alerts: escalates one level to High.
    assert incident_severity(["Medium"] * 5) == "High"


def test_incident_severity_escalation_caps_at_critical():
    assert incident_severity(["Critical"] * 10) == "Critical"


def test_correlate_alerts_groups_by_attack_type_and_destination_port():
    alerts = [_alert(destination_port=445) for _ in range(3)] + [_alert(destination_port=80)]
    incidents = correlate_alerts(alerts)
    assert len(incidents) == 2
    by_port = {i["destination_port"]: i for i in incidents}
    assert by_port[445]["alert_count"] == 3
    assert by_port[80]["alert_count"] == 1


def test_correlate_alerts_does_not_mix_different_attack_types_on_same_port():
    alerts = [_alert(attack_type="PortScan", destination_port=22), _alert(attack_type="SSH-Patator", destination_port=22)]
    incidents = correlate_alerts(alerts)
    assert len(incidents) == 2


def test_correlate_alerts_most_severe_first():
    alerts = (
        [_alert(attack_type="PortScan", severity="Medium", destination_port=1)]
        + [_alert(attack_type="DDoS", severity="Critical", destination_port=2)]
    )
    incidents = correlate_alerts(alerts)
    assert incidents[0]["severity"] == "Critical"


def test_correlate_alerts_includes_mitre_mapping_when_available():
    incidents = correlate_alerts([_alert(attack_type="PortScan")])
    assert incidents[0]["mitre_technique"] == "T1046"
    assert incidents[0]["mitre_tactic"] == "Discovery"


def test_correlate_alerts_leaves_mitre_fields_none_for_unmapped_attack_types():
    incidents = correlate_alerts([_alert(attack_type="Infiltration")])
    assert incidents[0]["mitre_technique"] is None


def test_correlate_alerts_handles_missing_destination_port():
    incidents = correlate_alerts([_alert(destination_port=None)])
    assert incidents[0]["destination_port"] is None
    assert "port varied" in incidents[0]["title"]
