"""Pydantic request/response contracts for the detection API.

Only fields the implementation actually supports are exposed - no MITRE
mapping, no incident correlation, no auth fields. Those are explicitly
future-phase work (see README "Recommended next phases").
"""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class FlowInput(BaseModel):
    """A single network flow's CICIDS-style feature values.

    Keys are matched against the model's feature_columns at inference time;
    unknown keys are ignored and missing keys are filled with 0 (and logged).
    """
    flow: dict[str, Any] = Field(..., description="Feature name -> value, e.g. {'Flow Duration': 123, ...}")


class DetectRequest(BaseModel):
    flow: dict[str, Any]


class DetectBatchRequest(BaseModel):
    flows: list[dict[str, Any]]


class DetectResponse(BaseModel):
    is_anomaly: bool
    attack_type: str
    severity: str
    confidence: float | None
    anomaly_score: float


class DetectBatchResponse(BaseModel):
    results: list[DetectResponse]
    total: int
    anomaly_count: int


class ModelInfoResponse(BaseModel):
    model_path: str | None
    n_features: int
    attack_classes: list[str]
    benign_label: str
    sklearn_version: str | None = None
    n_train_rows: int | None = None
    n_test_rows: int | None = None
    source_files: list[str] | None = None


class HealthResponse(BaseModel):
    status: str
    model_loaded: bool
