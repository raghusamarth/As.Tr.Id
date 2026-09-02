"""Tests for backend/db.py and backend/persistence.py - real SQLite writes
against a throwaway file per test, no FastAPI involved."""
import pytest

import backend.db as db
from backend.db import Alert, Detection, Incident, Scan
from backend.persistence import persist_scan


@pytest.fixture(autouse=True)
def _isolated_db(tmp_path):
    db.init_engine(f"sqlite:///{tmp_path / 'test.db'}")
    yield
    db.engine = None
    db.SessionLocal = None


def _scan_result():
    rows = [
        {"index": 0, "is_anomaly": False, "attack_type": "BENIGN", "severity": "None",
         "confidence": None, "anomaly_score": 0.1, "destination_port": 80, "top_features": []},
        {"index": 1, "is_anomaly": True, "attack_type": "PortScan", "severity": "Medium",
         "confidence": 0.8, "anomaly_score": -0.2, "destination_port": 445,
         "top_features": [{"feature": "Flow Duration", "z_score": 4.1}]},
        {"index": 2, "is_anomaly": True, "attack_type": "PortScan", "severity": "Medium",
         "confidence": 0.75, "anomaly_score": -0.25, "destination_port": 445, "top_features": []},
    ]
    summary = {
        "total_events": 3, "anomaly_count": 2, "anomaly_rate": 2 / 3,
        "attack_counts": {"PortScan": 2}, "severity_counts": {"Medium": 2},
    }
    return {"rows": rows, "summary": summary, "truncated": False}


def test_db_health_check_true_after_init():
    assert db.db_health_check() is True


def test_db_health_check_false_before_init():
    db.engine = None
    db.SessionLocal = None
    assert db.db_health_check() is False


def test_persist_scan_creates_scan_detections_alerts_and_incident():
    session = db.SessionLocal()
    try:
        scan = persist_scan(session, _scan_result(), filename="sample.csv")
        assert scan.id is not None
        assert scan.total_events == 3
        assert scan.anomaly_count == 2

        detections = session.query(Detection).filter(Detection.scan_id == scan.id).all()
        assert len(detections) == 3

        alerts = session.query(Alert).filter(Alert.scan_id == scan.id).all()
        assert len(alerts) == 2  # only the anomalous rows

        incidents = session.query(Incident).filter(Incident.scan_id == scan.id).all()
        # Both PortScan alerts share destination_port 445 -> one incident
        assert len(incidents) == 1
        assert incidents[0].alert_count == 2
        assert incidents[0].mitre_technique == "T1046"

        # Every alert in the group was linked back to that incident.
        assert all(a.incident_id == incidents[0].id for a in alerts)
    finally:
        session.close()


def test_persist_scan_preserves_explainability_on_detections():
    session = db.SessionLocal()
    try:
        scan = persist_scan(session, _scan_result(), filename="sample.csv")
        detections = session.query(Detection).filter(Detection.scan_id == scan.id).order_by(Detection.row_index).all()
        assert detections[1].top_features == [{"feature": "Flow Duration", "z_score": 4.1}]
        assert detections[0].top_features == []
    finally:
        session.close()
