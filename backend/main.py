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

import logging
import sys
from pathlib import Path

from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import config
from backend.schemas import (
    DetectBatchRequest,
    DetectBatchResponse,
    DetectRequest,
    DetectResponse,
    HealthResponse,
    ModelInfoResponse,
)
from backend.service import DetectionService
from ml.inference.detector import Detector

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


@app.exception_handler(Exception)
def unhandled_exception_handler(request, exc):
    logger.exception("Unhandled error on %s", request.url)
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})
