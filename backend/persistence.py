"""
Turns one DetectionService.scan_dataframe() result into persisted
Scan / Detection / Alert / Incident rows.

Kept separate from DetectionService (which only knows about ML) and from
main.py (which only knows about HTTP), so the persistence + correlation
wiring is independently testable without either FastAPI or a real model.
"""
from __future__ import annotations

import json

from sqlalchemy.orm import Session

from backend.correlation import correlate_alerts
from backend.db import Alert, Detection, Incident, Scan


def persist_scan(db: Session, scan_result: dict, filename: str | None) -> Scan:
    summary = scan_result["summary"]
    scan = Scan(
        filename=filename,
        total_events=summary["total_events"],
        anomaly_count=summary["anomaly_count"],
        anomaly_rate=summary["anomaly_rate"],
        truncated=scan_result.get("truncated", False),
        attack_counts_json=json.dumps(summary["attack_counts"]),
        severity_counts_json=json.dumps(summary["severity_counts"]),
    )
    db.add(scan)
    db.flush()  # assigns scan.id

    detection_by_index: dict[int, Detection] = {}
    for row in scan_result["rows"]:
        detection = Detection(
            scan_id=scan.id,
            row_index=row["index"],
            is_anomaly=row["is_anomaly"],
            attack_type=row["attack_type"],
            severity=row["severity"],
            confidence=row["confidence"],
            anomaly_score=row["anomaly_score"],
            destination_port=row.get("destination_port"),
            top_features_json=json.dumps(row.get("top_features", [])),
        )
        db.add(detection)
        detection_by_index[row["index"]] = detection
    db.flush()  # assigns each detection.id

    alert_objs: list[Alert] = []
    for row in scan_result["rows"]:
        if not row["is_anomaly"]:
            continue
        detection = detection_by_index[row["index"]]
        alert = Alert(
            scan_id=scan.id,
            detection_id=detection.id,
            attack_type=row["attack_type"],
            severity=row["severity"],
            confidence=row["confidence"],
            anomaly_score=row["anomaly_score"],
            destination_port=row.get("destination_port"),
        )
        db.add(alert)
        alert_objs.append(alert)
    db.flush()  # assigns each alert.id

    alert_dicts = [
        {
            "attack_type": a.attack_type,
            "severity": a.severity,
            "confidence": a.confidence,
            "anomaly_score": a.anomaly_score,
            "destination_port": a.destination_port,
            "_obj": a,
        }
        for a in alert_objs
    ]
    incidents = correlate_alerts(alert_dicts)

    for inc in incidents:
        incident = Incident(
            scan_id=scan.id,
            title=inc["title"],
            attack_type=inc["attack_type"],
            destination_port=inc["destination_port"],
            severity=inc["severity"],
            alert_count=inc["alert_count"],
            confidence_max=inc["confidence_max"],
            anomaly_score_min=inc["anomaly_score_min"],
            mitre_technique=inc["mitre_technique"],
            mitre_tactic=inc["mitre_tactic"],
            mitre_reason=inc["mitre_reason"],
        )
        db.add(incident)
        db.flush()  # assigns incident.id
        for a in inc["_alerts"]:
            a["_obj"].incident_id = incident.id

    db.commit()
    db.refresh(scan)
    return scan
