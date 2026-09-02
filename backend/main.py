"""
As.Tr.Id detection API.

    API
     v
    DetectionService
     v
    Detector (preprocess -> IsolationForest -> RandomForest)
     v
    Structured DetectionResult
     v
    backend.persistence (Scan / Detection / Alert / Incident rows)

Run locally with:
    uvicorn backend.main:app --reload --port 8000
"""
from __future__ import annotations

import io
import json
import logging
import sys
from contextlib import asynccontextmanager
from pathlib import Path

import pandas as pd
import requests
from fastapi import Depends, FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func
from sqlalchemy.orm import Session

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import config
from backend import agent
from backend.db import Alert as AlertModel
from backend.db import Detection as DetectionModel
from backend.db import Incident as IncidentModel
from backend.db import Scan as ScanModel
from backend.db import db_health_check, get_db, init_engine
from backend.llm import ask_ollama, build_soc_prompt
from backend.persistence import persist_scan
from backend.schemas import (
    AgentInvestigateRequest,
    AgentInvestigateResponse,
    AlertItem,
    ConfusedPair,
    DetectBatchRequest,
    DetectBatchResponse,
    DetectRequest,
    DetectResponse,
    ErrorAnalysisResponse,
    HealthResponse,
    IncidentDetailResponse,
    IncidentListItem,
    MetricsResponse,
    ModelInfoResponse,
    PerClassMetric,
    ScanDetailResponse,
    ScanListItem,
    ScanResponse,
    SocSummaryRequest,
    SocSummaryResponse,
)
from backend.service import DetectionService
from ml.inference.detector import Detector

FRONTEND_DIR = Path(__file__).resolve().parents[1] / "frontend"

logging.basicConfig(
    level=getattr(logging, config.LOG_LEVEL, logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("astrid.api")

_service: DetectionService | None = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _service
    # The database is initialized regardless of whether the model loads, so
    # /health's database check and the /api/v1/scans, /incidents, /alerts
    # endpoints work even before a model has been trained.
    init_engine()
    try:
        detector = Detector.from_path(config.MODEL_PATH)
        _service = DetectionService(detector)
        logger.info("Model loaded from %s", config.MODEL_PATH)
    except FileNotFoundError as e:
        # Don't crash the process - /health should report the real state so
        # an operator (or a test) can see "model not loaded" instead of the
        # API failing to start at all.
        logger.error("Model failed to load: %s", e)
        _service = None
    yield


app = FastAPI(
    title="As.Tr.Id Detection API",
    description="Autonomous Network Threat Detection - two-stage IsolationForest -> RandomForest pipeline, "
                 "with persisted scans/alerts/incidents and a read-only AI SOC investigation agent.",
    version="0.4.0",
    lifespan=lifespan,
)


def _require_service() -> DetectionService:
    if _service is None:
        raise HTTPException(
            status_code=503,
            detail=f"Model not loaded. Expected artifact at {config.MODEL_PATH}. "
                    f"Run `python -m ml.training.train` first.",
        )
    return _service


def _ai_assistant_available() -> bool:
    """Real check, not hardcoded: a short-timeout GET against the local
    Ollama instance. A closed port fails fast (connection refused), so this
    doesn't meaningfully slow /health down when Ollama isn't running."""
    try:
        resp = requests.get(f"{config.OLLAMA_HOST}/api/tags", timeout=0.5)
        return resp.status_code == 200
    except requests.RequestException:
        return False


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(
        status="ok",
        model_loaded=_service is not None,
        database_connected=db_health_check(),
        ai_assistant_available=_ai_assistant_available(),
    )


@app.post("/api/v1/detect", response_model=DetectResponse)
def detect(req: DetectRequest) -> DetectResponse:
    service = _require_service()
    try:
        result = service.detect(req.flow)
    except Exception as e:
        logger.exception("Prediction error")
        raise HTTPException(status_code=400, detail=f"Prediction failed: {e}") from e
    return DetectResponse(**result)


@app.post("/api/v1/detect/batch", response_model=DetectBatchResponse)
def detect_batch(req: DetectBatchRequest) -> DetectBatchResponse:
    service = _require_service()
    if not req.flows:
        raise HTTPException(status_code=400, detail="`flows` must be a non-empty list")
    try:
        result = service.detect_batch(req.flows)
    except Exception as e:
        logger.exception("Batch prediction error")
        raise HTTPException(status_code=400, detail=f"Batch prediction failed: {e}") from e
    return DetectBatchResponse(**result)


@app.get("/api/v1/model/info", response_model=ModelInfoResponse)
def model_info() -> ModelInfoResponse:
    service = _require_service()
    info = service.model_info()
    return ModelInfoResponse(
        model_path=info.get("model_path"),
        n_features=info.get("n_features", 0),
        attack_classes=info.get("attack_classes", []),
        benign_label=info.get("benign_label", "BENIGN"),
        sklearn_version=info.get("sklearn_version"),
        n_train_rows=info.get("n_train_rows"),
        n_test_rows=info.get("n_test_rows"),
        source_files=info.get("source_files"),
    )


@app.get("/api/v1/model/metrics", response_model=MetricsResponse)
def model_metrics() -> MetricsResponse:
    """Real evaluation numbers from results/metrics.json (produced by
    ml.training.train / ml.evaluation.evaluate). 404s if that file isn't
    present rather than inventing numbers."""
    metrics_path = Path(config.RESULTS_DIR) / "metrics.json"
    if not metrics_path.exists():
        raise HTTPException(
            status_code=404,
            detail=f"No metrics.json at {metrics_path}. Run `python -m ml.training.train` first.",
        )
    with open(metrics_path) as f:
        m = json.load(f)
    e2e = m.get("end_to_end", {})
    iso = m.get("isolation_forest_binary_detection", {})
    rf = m.get("random_forest_on_true_attacks_only", {})
    baseline = m.get("isolation_forest_binary_detection_baseline_auto", {})
    return MetricsResponse(
        end_to_end_accuracy=e2e.get("accuracy"),
        end_to_end_macro_f1=(e2e.get("macro_avg") or {}).get("f1-score"),
        end_to_end_weighted_f1=(e2e.get("weighted_avg") or {}).get("f1-score"),
        isolation_forest_binary_f1=iso.get("f1"),
        isolation_forest_binary_precision=iso.get("precision"),
        isolation_forest_binary_recall=iso.get("recall"),
        random_forest_macro_f1=(rf.get("macro avg") or {}).get("f1-score"),
        random_forest_accuracy=rf.get("accuracy"),
        n_test_rows=m.get("n_test_rows"),
        iso_threshold=iso.get("threshold_used"),
        isolation_forest_binary_f1_baseline_auto=baseline.get("f1"),
        isolation_forest_binary_recall_baseline_auto=baseline.get("recall"),
    )


@app.get("/api/v1/model/error-analysis", response_model=ErrorAnalysisResponse)
def model_error_analysis() -> ErrorAnalysisResponse:
    """Where the model actually fails - worst-recall attack classes, most
    confused label pairs, and the benign false-positive rate - read straight
    from results/error_analysis.json and results/per_class_metrics.csv, both
    produced once by ml.training.train. 404s if training hasn't run yet."""
    results_dir = Path(config.RESULTS_DIR)
    error_path = results_dir / "error_analysis.json"
    per_class_path = results_dir / "per_class_metrics.csv"
    if not error_path.exists():
        raise HTTPException(
            status_code=404,
            detail=f"No error_analysis.json at {error_path}. Run `python -m ml.training.train` first.",
        )
    with open(error_path) as f:
        data = json.load(f)

    per_class: list[PerClassMetric] = []
    if per_class_path.exists():
        import csv as _csv
        with open(per_class_path, newline="") as f:
            for row in _csv.DictReader(f):
                per_class.append(PerClassMetric(
                    **{"class": row["class"], "precision": float(row["precision"]),
                       "recall": float(row["recall"]), "f1": float(row["f1"]), "support": int(row["support"])}
                ))

    return ErrorAnalysisResponse(
        worst_recall_attack_classes=data.get("worst_recall_attack_classes", []),
        most_confused_pairs=[ConfusedPair(**p) for p in data.get("most_confused_pairs", [])],
        benign_false_positive_rate=data.get("benign_false_positive_rate", 0.0),
        n_benign_test_rows=data.get("n_benign_test_rows", 0),
        n_benign_incorrectly_flagged=data.get("n_benign_incorrectly_flagged", 0),
        per_class=per_class,
    )


@app.post("/api/v1/scan", response_model=ScanResponse)
async def scan(
    file: UploadFile = File(..., description="A CICIDS-format CSV (one of the day files, or a subset)."),
    max_rows: int = Query(500, ge=1, le=5000, description="Max rows to process from the upload."),
    db: Session = Depends(get_db),
) -> ScanResponse:
    """Batch-detect every row of an uploaded CICIDS CSV, then persist the
    scan, its per-row detections, the anomalous subset as alerts, and the
    deterministic incident grouping over those alerts (see
    backend/correlation.py). The frontend animates revealing rows
    client-side for the live-feed feel; this endpoint itself is a plain
    batch computation, not a live network capture."""
    service = _require_service()
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Please upload a .csv file")
    raw = await file.read()
    if len(raw) > config.MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Upload is {len(raw)} bytes, which exceeds the {config.MAX_UPLOAD_BYTES}-byte limit.",
        )
    try:
        df = pd.read_csv(io.BytesIO(raw), low_memory=False)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Could not parse CSV: {e}") from e
    if df.empty:
        raise HTTPException(status_code=400, detail="Uploaded CSV has no rows")
    try:
        result = service.scan_dataframe(df, max_rows=max_rows)
    except Exception as e:
        logger.exception("Scan error")
        raise HTTPException(status_code=400, detail=f"Scan failed: {e}") from e

    scan_row = persist_scan(db, result, filename=file.filename)
    return ScanResponse(**result, scan_id=scan_row.id)


@app.get("/api/v1/scans", response_model=list[ScanListItem])
def list_scans(limit: int = Query(20, ge=1, le=200), db: Session = Depends(get_db)) -> list[ScanListItem]:
    """Recent scans, most recent first - the 'Recent Scans' list that
    survives a browser refresh, since scans are now actually persisted."""
    rows = db.query(ScanModel).order_by(ScanModel.created_at.desc()).limit(limit).all()
    out = []
    for s in rows:
        incident_count = db.query(func.count(IncidentModel.id)).filter(IncidentModel.scan_id == s.id).scalar() or 0
        out.append(ScanListItem(
            id=s.id, created_at=s.created_at, filename=s.filename, total_events=s.total_events,
            anomaly_count=s.anomaly_count, anomaly_rate=s.anomaly_rate, truncated=s.truncated,
            incident_count=incident_count,
        ))
    return out


@app.get("/api/v1/scans/{scan_id}", response_model=ScanDetailResponse)
def get_scan(scan_id: int, db: Session = Depends(get_db)) -> ScanDetailResponse:
    s = db.get(ScanModel, scan_id)
    if s is None:
        raise HTTPException(status_code=404, detail=f"No scan with id {scan_id}")
    detections = db.query(DetectionModel).filter(DetectionModel.scan_id == scan_id).order_by(DetectionModel.row_index).all()
    return ScanDetailResponse(
        id=s.id, created_at=s.created_at, filename=s.filename, total_events=s.total_events,
        anomaly_count=s.anomaly_count, anomaly_rate=s.anomaly_rate, truncated=s.truncated,
        attack_counts=s.attack_counts, severity_counts=s.severity_counts,
        rows=[
            {
                "index": d.row_index, "is_anomaly": d.is_anomaly, "attack_type": d.attack_type,
                "severity": d.severity, "confidence": d.confidence, "anomaly_score": d.anomaly_score,
                "destination_port": d.destination_port, "top_features": d.top_features,
            }
            for d in detections
        ],
    )


@app.get("/api/v1/incidents", response_model=list[IncidentListItem])
def list_incidents(
    scan_id: int | None = Query(None, description="Filter to one scan's incidents"),
    limit: int = Query(50, ge=1, le=500),
    db: Session = Depends(get_db),
) -> list[IncidentListItem]:
    q = db.query(IncidentModel)
    if scan_id is not None:
        q = q.filter(IncidentModel.scan_id == scan_id)
    rows = q.order_by(IncidentModel.created_at.desc()).limit(limit).all()
    return [IncidentListItem.model_validate(r) for r in rows]


@app.get("/api/v1/incidents/{incident_id}", response_model=IncidentDetailResponse)
def get_incident(incident_id: int, db: Session = Depends(get_db)) -> IncidentDetailResponse:
    inc = db.get(IncidentModel, incident_id)
    if inc is None:
        raise HTTPException(status_code=404, detail=f"No incident with id {incident_id}")
    alerts = db.query(AlertModel).filter(AlertModel.incident_id == incident_id).order_by(AlertModel.created_at).all()
    return IncidentDetailResponse(
        id=inc.id, scan_id=inc.scan_id, created_at=inc.created_at, title=inc.title,
        attack_type=inc.attack_type, destination_port=inc.destination_port, severity=inc.severity,
        alert_count=inc.alert_count, confidence_max=inc.confidence_max, anomaly_score_min=inc.anomaly_score_min,
        mitre_technique=inc.mitre_technique, mitre_tactic=inc.mitre_tactic, mitre_reason=inc.mitre_reason,
        alerts=[AlertItem.model_validate(a) for a in alerts],
    )


@app.get("/api/v1/alerts", response_model=list[AlertItem])
def list_alerts(
    scan_id: int | None = Query(None),
    limit: int = Query(100, ge=1, le=1000),
    db: Session = Depends(get_db),
) -> list[AlertItem]:
    q = db.query(AlertModel)
    if scan_id is not None:
        q = q.filter(AlertModel.scan_id == scan_id)
    rows = q.order_by(AlertModel.created_at.desc()).limit(limit).all()
    return [AlertItem.model_validate(r) for r in rows]


@app.post("/api/v1/soc-summary", response_model=SocSummaryResponse)
def soc_summary(req: SocSummaryRequest) -> SocSummaryResponse:
    """Ask the local Ollama model (analyst-assistance only) to write a full
    incident report about a detection summary that has ALREADY been computed
    by /api/v1/scan, optionally naming specific flagged incidents. This
    endpoint never makes or changes the detection decision - it only
    explains data it's handed."""
    flagged = [f.model_dump() for f in req.flagged_incidents]
    prompt = build_soc_prompt(req.summary.model_dump(), flagged)
    report = ask_ollama(prompt)
    return SocSummaryResponse(report=report, llm_available=not report.startswith("[LLM unavailable"))


@app.post("/api/v1/agent/investigate", response_model=AgentInvestigateResponse)
def agent_investigate(req: AgentInvestigateRequest, db: Session = Depends(get_db)) -> AgentInvestigateResponse:
    """Read-only AI SOC investigation agent (see backend/agent.py and
    backend/agent_tools.py). Analyst-assistance only, same guarantee as
    /api/v1/soc-summary: this endpoint never changes a detection result,
    attack classification, severity, or any database record - it can only
    read what /api/v1/scan already persisted, through a whitelisted set of
    read-only tools, and never executes shell commands or arbitrary SQL."""
    result = agent.investigate(db, req.message, req.incident_id)
    return AgentInvestigateResponse(
        answer=result.answer,
        evidence=result.evidence,
        tools_used=result.tools_used,
        incident_ids=result.incident_ids,
        mitre=result.mitre,
        provider=result.provider,
        llm_available=result.llm_available,
    )


@app.exception_handler(Exception)
def unhandled_exception_handler(request, exc):
    logger.exception("Unhandled error on %s", request.url)
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


# Serve the frontend (static SPA) at "/". Mounted LAST so it never shadows
# the API routes above - Starlette matches routes in registration order, and
# a StaticFiles mount at "/" only catches paths nothing earlier matched.
if FRONTEND_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")
else:
    logger.warning("Frontend directory not found at %s - static UI will not be served.", FRONTEND_DIR)
