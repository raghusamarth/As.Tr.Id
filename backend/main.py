"""
As.Tr.Id detection API.

    API
     v
    DetectionService
     v
    Detector (preprocess -> IsolationForest -> RandomForest)
     v
    Structured DetectionResult

Run locally with:
    uvicorn backend.main:app --reload --port 8000
"""
from __future__ import annotations

import io
import json
import logging
import sys
from pathlib import Path

from contextlib import asynccontextmanager

import pandas as pd
from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import config
from backend.llm import ask_ollama, build_soc_prompt
from backend.schemas import (
    DetectBatchRequest,
    DetectBatchResponse,
    DetectRequest,
    DetectResponse,
    HealthResponse,
    MetricsResponse,
    ModelInfoResponse,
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
    description="Autonomous Network Threat Detection - two-stage IsolationForest -> RandomForest pipeline.",
    version="0.2.0",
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


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(status="ok", model_loaded=_service is not None)


@app.post("/api/v1/detect", response_model=DetectResponse)
def detect(req: DetectRequest) -> DetectResponse:
    service = _require_service()
    try:
        result = service.detect(req.flow)
    except Exception as e:
        logger.exception("Prediction error")
        raise HTTPException(status_code=400, detail=f"Prediction failed: {e}")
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
        raise HTTPException(status_code=400, detail=f"Batch prediction failed: {e}")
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
    )


@app.post("/api/v1/scan", response_model=ScanResponse)
async def scan(
    file: UploadFile = File(..., description="A CICIDS-format CSV (one of the day files, or a subset)."),
    max_rows: int = Query(500, ge=1, le=5000, description="Max rows to process from the upload."),
) -> ScanResponse:
    """Batch-detect every row of an uploaded CICIDS CSV. Server-side
    equivalent of the old Streamlit 'radar scan' loop - same Detector call
    per row, computed in one request. The frontend animates revealing rows
    client-side for the live-feed feel; this endpoint itself is a plain
    batch computation, not a live network capture."""
    service = _require_service()
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Please upload a .csv file")
    try:
        raw = await file.read()
        df = pd.read_csv(io.BytesIO(raw), low_memory=False)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Could not parse CSV: {e}")
    if df.empty:
        raise HTTPException(status_code=400, detail="Uploaded CSV has no rows")
    try:
        result = service.scan_dataframe(df, max_rows=max_rows)
    except Exception as e:
        logger.exception("Scan error")
        raise HTTPException(status_code=400, detail=f"Scan failed: {e}")
    return ScanResponse(**result)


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
