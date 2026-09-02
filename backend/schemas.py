"""Pydantic request/response contracts for the detection API.

Only fields the implementation actually supports are exposed - no MITRE
mapping, no incident correlation, no auth fields. Those are explicitly
future-phase work (see README "Recommended next phases").
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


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
    top_features: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Up to 3 feature/z-score pairs explaining an anomalous flow - empty for BENIGN.",
    )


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
    database_connected: bool = False
    ai_assistant_available: bool = False


class ScanRowResult(BaseModel):
    index: int
    is_anomaly: bool
    attack_type: str
    severity: str
    confidence: float | None
    anomaly_score: float
    destination_port: int | None = None
    top_features: list[dict[str, Any]] = Field(default_factory=list)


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
    scan_id: int | None = Field(
        default=None,
        description="Persisted Scan row id - fetch it again later via GET /api/v1/scans/{scan_id}.",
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
    iso_threshold: float | None = None
    isolation_forest_binary_f1_baseline_auto: float | None = None
    isolation_forest_binary_recall_baseline_auto: float | None = None


class PerClassMetric(BaseModel):
    """One row of results/per_class_metrics.csv."""
    class_name: str = Field(alias="class")
    precision: float
    recall: float
    f1: float
    support: int

    model_config = ConfigDict(populate_by_name=True)


class ConfusedPair(BaseModel):
    true_label: str
    predicted_label: str
    count: int


class ErrorAnalysisResponse(BaseModel):
    """Real content of results/error_analysis.json - 404s if training hasn't
    produced it yet, same policy as /api/v1/model/metrics."""
    worst_recall_attack_classes: list[dict[str, Any]]
    most_confused_pairs: list[ConfusedPair]
    benign_false_positive_rate: float
    n_benign_test_rows: int
    n_benign_incorrectly_flagged: int
    per_class: list[PerClassMetric]


class ScanListItem(BaseModel):
    id: int
    created_at: datetime
    filename: str | None
    total_events: int
    anomaly_count: int
    anomaly_rate: float
    truncated: bool
    incident_count: int

    model_config = ConfigDict(from_attributes=True)


class ScanDetailResponse(BaseModel):
    id: int
    created_at: datetime
    filename: str | None
    total_events: int
    anomaly_count: int
    anomaly_rate: float
    truncated: bool
    attack_counts: dict[str, int]
    severity_counts: dict[str, int]
    rows: list[ScanRowResult]


class IncidentListItem(BaseModel):
    id: int
    scan_id: int
    created_at: datetime
    title: str
    attack_type: str
    destination_port: int | None
    severity: str
    alert_count: int
    confidence_max: float | None
    anomaly_score_min: float | None
    mitre_technique: str | None
    mitre_tactic: str | None
    mitre_reason: str | None

    model_config = ConfigDict(from_attributes=True)


class AlertItem(BaseModel):
    id: int
    scan_id: int
    detection_id: int
    incident_id: int | None
    created_at: datetime
    attack_type: str
    severity: str
    confidence: float | None
    anomaly_score: float
    destination_port: int | None

    model_config = ConfigDict(from_attributes=True)


class IncidentDetailResponse(IncidentListItem):
    alerts: list[AlertItem]


class AgentInvestigateRequest(BaseModel):
    message: str = Field(..., description="The analyst's question, in plain English.")
    incident_id: int | None = Field(
        default=None,
        description="Optional incident to focus the investigation on. When set, the agent always "
                    "retrieves this incident and its events before doing anything else.",
    )


class AgentEvidenceItem(BaseModel):
    """One tool call the agent made, and exactly what it got back - the real
    evidence trail, not a hidden chain-of-thought (see backend/agent.py)."""
    tool: str
    args: dict[str, Any]
    summary: str
    data: dict[str, Any]


class AgentMitreItem(BaseModel):
    attack_type: str | None = None
    technique_id: str | None = None
    technique_name: str | None = None
    tactic: str | None = None
    reason: str | None = None


class AgentInvestigateResponse(BaseModel):
    answer: str = Field(..., description="## EVIDENCE / ## ASSESSMENT / ## MITRE ATT&CK / ## RECOMMENDED ACTIONS sections.")
    evidence: list[AgentEvidenceItem]
    tools_used: list[str]
    incident_ids: list[int]
    mitre: list[AgentMitreItem]
    provider: str
    llm_available: bool
