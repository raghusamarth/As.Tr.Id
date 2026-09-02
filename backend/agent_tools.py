"""
Read-only tools for the AI SOC investigation agent.

Every function below reads through the exact same SQLAlchemy models
(backend/db.py), the same MITRE lookup (backend/mitre.py), and the same
results/*.json files the REST API already exposes via backend/main.py -
nothing here duplicates query logic the API doesn't already have, and
nothing here writes to the database. The LLM never sees a table name or a
SQL string: backend/agent.py only ever hands it this module's JSON-
serializable return values, and only ever calls a tool through run_tool()
below, which validates the tool name and argument types against the TOOLS
whitelist before anything is invoked.

Every tool function returns a plain dict - either the requested data, or
`{"error": "..."}` if the thing asked for doesn't exist. Tools never raise
for "not found" - that keeps backend/agent.py's loop simple (an error is
just another piece of evidence) and keeps a bad incident_id from ever
becoming a 500.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from sqlalchemy.orm import Session

import config
from backend.correlation import SEVERITY_RANK
from backend.db import Alert as AlertModel
from backend.db import Detection as DetectionModel
from backend.db import Incident as IncidentModel
from backend.db import Scan as ScanModel
from backend.mitre import lookup_mitre

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Individual tools. Each takes `db` first (even the two that don't need it,
# for a uniform fn(db, **args) call signature in run_tool) plus keyword args.
# ---------------------------------------------------------------------------

def get_incident(db: Session, incident_id: int) -> dict:
    inc = db.get(IncidentModel, incident_id)
    if inc is None:
        return {"error": f"No incident with id {incident_id}"}
    return {
        "id": inc.id,
        "scan_id": inc.scan_id,
        "created_at": inc.created_at.isoformat(),
        "title": inc.title,
        "attack_type": inc.attack_type,
        "destination_port": inc.destination_port,
        "severity": inc.severity,
        "alert_count": inc.alert_count,
        "confidence_max": inc.confidence_max,
        "anomaly_score_min": inc.anomaly_score_min,
        "mitre_technique": inc.mitre_technique,
        "mitre_tactic": inc.mitre_tactic,
        "mitre_reason": inc.mitre_reason,
    }


def get_incident_events(db: Session, incident_id: int) -> dict:
    inc = db.get(IncidentModel, incident_id)
    if inc is None:
        return {"error": f"No incident with id {incident_id}"}
    alerts = (
        db.query(AlertModel)
        .filter(AlertModel.incident_id == incident_id)
        .order_by(AlertModel.created_at)
        .all()
    )
    return {
        "incident_id": incident_id,
        "event_count": len(alerts),
        "events": [
            {
                "alert_id": a.id,
                "detection_id": a.detection_id,
                "attack_type": a.attack_type,
                "severity": a.severity,
                "confidence": a.confidence,
                "anomaly_score": a.anomaly_score,
                "destination_port": a.destination_port,
                "created_at": a.created_at.isoformat(),
            }
            for a in alerts
        ],
    }


def get_detection(db: Session, detection_id: int) -> dict:
    d = db.get(DetectionModel, detection_id)
    if d is None:
        return {"error": f"No detection with id {detection_id}"}
    return {
        "id": d.id,
        "scan_id": d.scan_id,
        "row_index": d.row_index,
        "is_anomaly": d.is_anomaly,
        "attack_type": d.attack_type,
        "severity": d.severity,
        "confidence": d.confidence,
        "anomaly_score": d.anomaly_score,
        "destination_port": d.destination_port,
        "top_features": d.top_features,
    }


def get_scan(db: Session, scan_id: int) -> dict:
    s = db.get(ScanModel, scan_id)
    if s is None:
        return {"error": f"No scan with id {scan_id}"}
    return {
        "id": s.id,
        "filename": s.filename,
        "created_at": s.created_at.isoformat(),
        "total_events": s.total_events,
        "anomaly_count": s.anomaly_count,
        "anomaly_rate": s.anomaly_rate,
        "truncated": s.truncated,
        "attack_counts": s.attack_counts,
        "severity_counts": s.severity_counts,
    }


def get_recent_alerts(db: Session, limit: int = 10) -> dict:
    limit = max(1, min(int(limit), 50))
    alerts = db.query(AlertModel).order_by(AlertModel.created_at.desc()).limit(limit).all()
    return {
        "count": len(alerts),
        "alerts": [
            {
                "id": a.id,
                "scan_id": a.scan_id,
                "incident_id": a.incident_id,
                "attack_type": a.attack_type,
                "severity": a.severity,
                "confidence": a.confidence,
                "anomaly_score": a.anomaly_score,
                "destination_port": a.destination_port,
                "created_at": a.created_at.isoformat(),
            }
            for a in alerts
        ],
    }


def search_incidents(
    db: Session, severity: str | None = None, attack_type: str | None = None, limit: int = 10
) -> dict:
    """Most severe / largest group first - same ordering as
    backend.correlation.correlate_alerts, recomputed here since these rows
    may span many scans. Used both for explicit filtering ("PortScan
    incidents") and, with no filters, for "what's the highest-risk
    incident right now" - the first row of an unfiltered call is exactly
    that answer."""
    limit = max(1, min(int(limit), 50))
    q = db.query(IncidentModel)
    if severity:
        q = q.filter(IncidentModel.severity == severity)
    if attack_type:
        q = q.filter(IncidentModel.attack_type == attack_type)
    rows = q.all()
    rows.sort(key=lambda i: (-SEVERITY_RANK.get(i.severity, 0), -i.alert_count))
    rows = rows[:limit]
    return {
        "count": len(rows),
        "incidents": [
            {
                "id": i.id,
                "scan_id": i.scan_id,
                "title": i.title,
                "attack_type": i.attack_type,
                "destination_port": i.destination_port,
                "severity": i.severity,
                "alert_count": i.alert_count,
                "confidence_max": i.confidence_max,
                "mitre_technique": i.mitre_technique,
            }
            for i in rows
        ],
    }


def get_model_metrics(db: Session | None = None) -> dict:
    """Same source file and same field mapping as GET /api/v1/model/metrics
    (backend/main.py) - read independently here (not by calling that
    endpoint function) to avoid a backend.agent_tools <-> backend.main
    circular import; kept intentionally small so the duplication is a
    handful of dict lookups, not query logic."""
    metrics_path = Path(config.RESULTS_DIR) / "metrics.json"
    if not metrics_path.exists():
        return {"error": "No results/metrics.json yet - run `python -m ml.training.train` first."}
    with open(metrics_path) as f:
        m = json.load(f)
    e2e = m.get("end_to_end", {})
    iso = m.get("isolation_forest_binary_detection", {})
    rf = m.get("random_forest_on_true_attacks_only", {})
    return {
        "end_to_end_accuracy": e2e.get("accuracy"),
        "end_to_end_macro_f1": (e2e.get("macro_avg") or {}).get("f1-score"),
        "isolation_forest_binary_precision": iso.get("precision"),
        "isolation_forest_binary_recall": iso.get("recall"),
        "isolation_forest_binary_f1": iso.get("f1"),
        "random_forest_accuracy": rf.get("accuracy"),
        "random_forest_macro_f1": (rf.get("macro avg") or {}).get("f1-score"),
        "n_test_rows": m.get("n_test_rows"),
    }


def get_error_analysis(db: Session | None = None) -> dict:
    """Same source file as GET /api/v1/model/error-analysis - see the note
    on get_model_metrics above about the intentional small duplication."""
    error_path = Path(config.RESULTS_DIR) / "error_analysis.json"
    if not error_path.exists():
        return {"error": "No results/error_analysis.json yet - run `python -m ml.training.train` first."}
    with open(error_path) as f:
        data = json.load(f)
    return {
        "worst_recall_attack_classes": data.get("worst_recall_attack_classes", []),
        "most_confused_pairs": data.get("most_confused_pairs", []),
        "benign_false_positive_rate": data.get("benign_false_positive_rate"),
    }


def get_mitre_mapping(db: Session | None = None, attack_type: str = "") -> dict:
    mitre = lookup_mitre(attack_type)
    if mitre is None:
        return {
            "attack_type": attack_type,
            "mapping": None,
            "note": "No conservative single-technique MITRE mapping exists for this class - "
                    "see backend/mitre.py for which classes are deliberately left unmapped.",
        }
    return {"attack_type": attack_type, "mapping": mitre}


# ---------------------------------------------------------------------------
# Whitelist + validated dispatch. This is the ONLY way backend/agent.py ever
# calls a tool - it never does getattr()/eval() on model-controlled text.
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    params: dict[str, str]  # param name -> "int" | "str", for typed coercion + the prompt
    required: frozenset[str]
    fn: Callable[..., dict]


TOOLS: dict[str, ToolSpec] = {
    "get_incident": ToolSpec(
        "get_incident", "Get one incident's details by id.",
        {"incident_id": "int"}, frozenset({"incident_id"}), get_incident,
    ),
    "get_incident_events": ToolSpec(
        "get_incident_events", "Get the individual alert events that make up one incident.",
        {"incident_id": "int"}, frozenset({"incident_id"}), get_incident_events,
    ),
    "get_detection": ToolSpec(
        "get_detection", "Get one raw detection row by id (single flow's decision).",
        {"detection_id": "int"}, frozenset({"detection_id"}), get_detection,
    ),
    "get_scan": ToolSpec(
        "get_scan", "Get one scan's summary (counts, attack/severity breakdown) by id.",
        {"scan_id": "int"}, frozenset({"scan_id"}), get_scan,
    ),
    "get_recent_alerts": ToolSpec(
        "get_recent_alerts", "Get the most recent alerts across all scans (optional limit, default 10, max 50).",
        {"limit": "int"}, frozenset(), get_recent_alerts,
    ),
    "search_incidents": ToolSpec(
        "search_incidents",
        "Search incidents by severity and/or attack_type (both optional), most severe/largest first. "
        "Call with no filters to find the single highest-risk incident.",
        {"severity": "str", "attack_type": "str", "limit": "int"}, frozenset(), search_incidents,
    ),
    "get_model_metrics": ToolSpec(
        "get_model_metrics", "Get the model's real evaluation metrics (accuracy, precision, recall, F1).",
        {}, frozenset(), get_model_metrics,
    ),
    "get_error_analysis": ToolSpec(
        "get_error_analysis",
        "Get where the model struggles most: worst-recall attack classes, most-confused label pairs, "
        "benign false-positive rate.",
        {}, frozenset(), get_error_analysis,
    ),
    "get_mitre_mapping": ToolSpec(
        "get_mitre_mapping", "Get the potential MITRE ATT&CK technique for one attack_type, if one exists.",
        {"attack_type": "str"}, frozenset({"attack_type"}), get_mitre_mapping,
    ),
}


def run_tool(name: str, args: dict[str, Any], db: Session) -> dict:
    """Validate `name`/`args` against TOOLS and, only if they check out,
    call the matching function. Never raises - any problem (unknown tool,
    bad args, an unexpected exception inside the tool itself) comes back as
    `{"error": "..."}` so backend/agent.py can treat every call uniformly
    as one more piece of evidence and keep going."""
    spec = TOOLS.get(name)
    if spec is None:
        return {"error": f"Unknown tool: {name!r}. Available tools: {sorted(TOOLS)}"}
    if not isinstance(args, dict):
        return {"error": f"Arguments for {name} must be an object, got {type(args).__name__}"}

    missing = spec.required - set(args)
    if missing:
        return {"error": f"Missing required argument(s) for {name}: {sorted(missing)}"}

    clean: dict[str, Any] = {}
    try:
        for key, value in args.items():
            if key not in spec.params:
                continue  # ignore unexpected extra args instead of erroring
            expected = spec.params[key]
            if expected == "int":
                clean[key] = int(value)
            elif expected == "str":
                clean[key] = str(value)
            else:
                clean[key] = value
    except (TypeError, ValueError) as e:
        return {"error": f"Invalid argument value for {name}: {e}"}

    try:
        return spec.fn(db, **clean)
    except Exception as e:
        logger.exception("Tool %s raised", name)
        return {"error": f"{name} failed: {e}"}
