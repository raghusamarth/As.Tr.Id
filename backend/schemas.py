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


class ScanRowResult(BaseModel):
    index: int
    is_anomaly: bool
    attack_type: str
    severity: str
    confidence: float | None
    anomaly_score: float


class ScanSummary(BaseModel):
    total_events: int
    anomaly_count: int
    anomaly_rate: float
    attack_counts: dict[str, int]
    severity_counts: dict[str, int]


class ScanResponse(BaseModel):
    rows: list[ScanRowResult]
    summary: ScanSummary
    truncated: bool = Field(
        default=False,
        description="True if the uploaded file had more rows than max_rows and was trimmed.",
    )


class FlaggedIncident(BaseModel):
    """One specific detection worth calling out by name in an incident report
    - not just a count. Sent to /api/v1/soc-summary alongside the aggregate
    summary so the generated report can reference actual events instead of
    only totals."""
    index: int
    attack_type: str
    severity: str
    confidence: float | None
    anomaly_score: float


class SocSummaryRequest(BaseModel):
    summary: ScanSummary
    flagged_incidents: list[FlaggedIncident] = Field(
        default_factory=list,
        description="Top-severity detections from the scan (capped client-side), most severe first.",
    )


class SocSummaryResponse(BaseModel):
    report: str
    llm_available: bool


class MetricsResponse(BaseModel):
    """Real evaluation numbers from results/metrics.json, read as-is - never
    recomputed or embellished here. 404s (via /api/v1/model/metrics) if the
    file doesn't exist rather than returning fabricated numbers."""
    end_to_end_accuracy: float | None = None
    end_to_end_macro_f1: float | None = None
    end_to_end_weighted_f1: float | None = None
    isolation_forest_binary_f1: float | None = None
    isolation_forest_binary_precision: float | None = None
    isolation_forest_binary_recall: float | None = None
    random_forest_macro_f1: float | None = None
    random_forest_accuracy: float | None = None
    n_test_rows: int | None = None
