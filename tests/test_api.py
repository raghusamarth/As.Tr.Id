"""API tests. Uses a synthetic in-memory model (via monkeypatch) so these run
fast and don't depend on the real trained artifact being present on disk -
that keeps `pytest` green even before `python -m ml.training.train` has run.
"""
import io

import numpy as np
import pytest
from fastapi.testclient import TestClient
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler

import backend.db as db
import backend.main as main
from backend.service import DetectionService
from ml.inference.detector import Detector

FEATURE_COLUMNS = ["Destination Port", "Flow Duration", "Total Fwd Packets"]


@pytest.fixture(autouse=True)
def _isolated_db(tmp_path):
    """Every test gets its own throwaway SQLite file - never the real
    astrid.db - so scan/incident persistence tests don't leak into each
    other or into a developer's local database."""
    db.init_engine(f"sqlite:///{tmp_path / 'test.db'}")
    yield
    db.engine = None
    db.SessionLocal = None


def _make_toy_detector() -> Detector:
    rng = np.random.RandomState(0)
    benign = rng.normal(0, 1, size=(200, len(FEATURE_COLUMNS)))
    attacks = rng.normal(8, 1, size=(60, len(FEATURE_COLUMNS)))
    scaler = StandardScaler().fit(np.vstack([benign, attacks]))
    iso = IsolationForest(n_estimators=50, random_state=0).fit(scaler.transform(benign))
    attack_labels = np.array(["DDoS"] * 30 + ["PortScan"] * 30)
    rf = RandomForestClassifier(n_estimators=50, random_state=0).fit(
        scaler.transform(attacks), attack_labels
    )
    return Detector(
        feature_columns=FEATURE_COLUMNS,
        scaler=scaler,
        iso_forest=iso,
        rf_clf=rf,
        benign_label="BENIGN",
        attack_classes=["DDoS", "PortScan"],
        metadata={"sklearn_version": "test"},
        model_path="in-memory-test-model",
    )


@pytest.fixture
def client_with_model():
    main._service = DetectionService(_make_toy_detector())
    yield TestClient(main.app)
    main._service = None


@pytest.fixture
def client_without_model():
    main._service = None
    yield TestClient(main.app)


def test_health_reports_model_loaded(client_with_model):
    resp = client_with_model.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["model_loaded"] is True
    # Real checks, not hardcoded: the isolated test DB is always connectable,
    # and no Ollama instance runs in the test environment.
    assert body["database_connected"] is True
    assert body["ai_assistant_available"] is False


def test_health_reports_model_not_loaded(client_without_model):
    resp = client_without_model.get("/health")
    assert resp.status_code == 200
    assert resp.json()["model_loaded"] is False


def test_detect_benign_like_flow(client_with_model):
    flow = {c: 0.0 for c in FEATURE_COLUMNS}
    resp = client_with_model.post("/api/v1/detect", json={"flow": flow})
    assert resp.status_code == 200
    body = resp.json()
    assert body["is_anomaly"] is False
    assert body["attack_type"] == "BENIGN"
    assert body["severity"] == "None"


def test_detect_attack_like_flow(client_with_model):
    flow = {c: 8.0 for c in FEATURE_COLUMNS}
    resp = client_with_model.post("/api/v1/detect", json={"flow": flow})
    assert resp.status_code == 200
    body = resp.json()
    assert body["is_anomaly"] is True
    assert body["attack_type"] in {"DDoS", "PortScan"}
    assert body["severity"] in {"Critical", "Medium"}


def test_detect_batch(client_with_model):
    flows = [{c: 0.0 for c in FEATURE_COLUMNS}, {c: 8.0 for c in FEATURE_COLUMNS}]
    resp = client_with_model.post("/api/v1/detect/batch", json={"flows": flows})
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 2
    assert len(body["results"]) == 2


def test_detect_batch_rejects_empty_list(client_with_model):
    resp = client_with_model.post("/api/v1/detect/batch", json={"flows": []})
    assert resp.status_code == 400


def test_detect_returns_503_when_model_not_loaded(client_without_model):
    flow = {c: 0.0 for c in FEATURE_COLUMNS}
    resp = client_without_model.post("/api/v1/detect", json={"flow": flow})
    assert resp.status_code == 503


def test_detect_rejects_invalid_input_shape(client_with_model):
    # `flow` must be an object, not a list
    resp = client_with_model.post("/api/v1/detect", json={"flow": [1, 2, 3]})
    assert resp.status_code == 422


def test_model_info(client_with_model):
    resp = client_with_model.get("/api/v1/model/info")
    assert resp.status_code == 200
    body = resp.json()
    assert body["n_features"] == len(FEATURE_COLUMNS)
    assert set(body["attack_classes"]) == {"DDoS", "PortScan"}


def _csv_bytes(rows: list[dict]) -> bytes:
    import pandas as pd
    buf = io.StringIO()
    pd.DataFrame(rows).to_csv(buf, index=False)
    return buf.getvalue().encode()


def test_scan_returns_one_result_per_row_and_a_summary(client_with_model):
    rows = [{c: 0.0 for c in FEATURE_COLUMNS} for _ in range(3)] + \
           [{c: 8.0 for c in FEATURE_COLUMNS} for _ in range(2)]
    csv_bytes = _csv_bytes(rows)
    resp = client_with_model.post(
        "/api/v1/scan?max_rows=10",
        files={"file": ("sample.csv", csv_bytes, "text/csv")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert len(body["rows"]) == 5
    assert body["summary"]["total_events"] == 5
    assert body["summary"]["anomaly_count"] >= 1
    assert body["truncated"] is False
    assert isinstance(body["scan_id"], int)


def test_scan_rejects_upload_over_size_limit(client_with_model, monkeypatch):
    import config
    monkeypatch.setattr(config, "MAX_UPLOAD_BYTES", 100)  # tiny limit for the test
    rows = [{c: 0.0 for c in FEATURE_COLUMNS} for _ in range(50)]
    csv_bytes = _csv_bytes(rows)
    assert len(csv_bytes) > 100
    resp = client_with_model.post(
        "/api/v1/scan",
        files={"file": ("sample.csv", csv_bytes, "text/csv")},
    )
    assert resp.status_code == 413


def test_scan_persists_and_is_retrievable(client_with_model):
    rows = [{c: 0.0 for c in FEATURE_COLUMNS} for _ in range(2)] + \
           [{c: 8.0 for c in FEATURE_COLUMNS} for _ in range(3)]
    csv_bytes = _csv_bytes(rows)
    scan_resp = client_with_model.post(
        "/api/v1/scan", files={"file": ("sample.csv", csv_bytes, "text/csv")},
    )
    scan_id = scan_resp.json()["scan_id"]

    # It shows up in the recent-scans list...
    list_resp = client_with_model.get("/api/v1/scans")
    assert list_resp.status_code == 200
    ids = [s["id"] for s in list_resp.json()]
    assert scan_id in ids

    # ...and its full detail (including every row) is fetchable by id, so a
    # scan survives a browser refresh instead of vanishing.
    detail_resp = client_with_model.get(f"/api/v1/scans/{scan_id}")
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert detail["total_events"] == 5
    assert len(detail["rows"]) == 5

    # Every anomalous row became an alert...
    alerts_resp = client_with_model.get(f"/api/v1/alerts?scan_id={scan_id}")
    assert alerts_resp.status_code == 200
    alerts = alerts_resp.json()
    assert len(alerts) == detail["anomaly_count"]

    # ...and those alerts were grouped into at least one incident.
    incidents_resp = client_with_model.get(f"/api/v1/incidents?scan_id={scan_id}")
    assert incidents_resp.status_code == 200
    incidents = incidents_resp.json()
    assert len(incidents) >= 1
    assert sum(i["alert_count"] for i in incidents) == len(alerts)

    incident_id = incidents[0]["id"]
    incident_detail = client_with_model.get(f"/api/v1/incidents/{incident_id}")
    assert incident_detail.status_code == 200
    assert len(incident_detail.json()["alerts"]) == incidents[0]["alert_count"]


def test_get_scan_404s_for_unknown_id(client_with_model):
    resp = client_with_model.get("/api/v1/scans/999999")
    assert resp.status_code == 404


def test_get_incident_404s_for_unknown_id(client_with_model):
    resp = client_with_model.get("/api/v1/incidents/999999")
    assert resp.status_code == 404


def test_scan_truncates_when_over_max_rows(client_with_model):
    rows = [{c: 0.0 for c in FEATURE_COLUMNS} for _ in range(10)]
    csv_bytes = _csv_bytes(rows)
    resp = client_with_model.post(
        "/api/v1/scan?max_rows=4",
        files={"file": ("sample.csv", csv_bytes, "text/csv")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert len(body["rows"]) == 4
    assert body["truncated"] is True


def test_scan_rejects_non_csv_upload(client_with_model):
    resp = client_with_model.post(
        "/api/v1/scan",
        files={"file": ("sample.txt", b"not a csv", "text/plain")},
    )
    assert resp.status_code == 400


def test_scan_returns_503_when_model_not_loaded(client_without_model):
    csv_bytes = _csv_bytes([{c: 0.0 for c in FEATURE_COLUMNS}])
    resp = client_without_model.post(
        "/api/v1/scan",
        files={"file": ("sample.csv", csv_bytes, "text/csv")},
    )
    assert resp.status_code == 503


def test_model_metrics_404s_when_results_missing(client_with_model, tmp_path, monkeypatch):
    import config
    monkeypatch.setattr(config, "RESULTS_DIR", tmp_path / "no_such_dir")
    resp = client_with_model.get("/api/v1/model/metrics")
    assert resp.status_code == 404


def test_model_metrics_reads_real_metrics_json(client_with_model, tmp_path, monkeypatch):
    import json

    import config
    metrics = {
        "n_test_rows": 100,
        "end_to_end": {"accuracy": 0.9, "macro_avg": {"f1-score": 0.5}, "weighted_avg": {"f1-score": 0.85}},
        "isolation_forest_binary_detection": {"precision": 0.6, "recall": 0.5, "f1": 0.55},
        "random_forest_on_true_attacks_only": {"accuracy": 0.99, "macro avg": {"f1-score": 0.9}},
    }
    (tmp_path / "metrics.json").write_text(json.dumps(metrics))
    monkeypatch.setattr(config, "RESULTS_DIR", tmp_path)
    resp = client_with_model.get("/api/v1/model/metrics")
    assert resp.status_code == 200
    body = resp.json()
    assert body["end_to_end_accuracy"] == 0.9
    assert body["isolation_forest_binary_f1"] == 0.55
    assert body["random_forest_macro_f1"] == 0.9


def test_error_analysis_404s_when_results_missing(client_with_model, tmp_path, monkeypatch):
    import config
    monkeypatch.setattr(config, "RESULTS_DIR", tmp_path / "no_such_dir")
    resp = client_with_model.get("/api/v1/model/error-analysis")
    assert resp.status_code == 404


def test_error_analysis_reads_real_files(client_with_model, tmp_path, monkeypatch):
    import json

    import config
    error_analysis = {
        "worst_recall_attack_classes": [{"class": "Infiltration", "recall": 0.1, "support": 7}],
        "most_confused_pairs": [{"true_label": "DDoS", "predicted_label": "PortScan", "count": 3}],
        "benign_false_positive_rate": 0.02,
        "n_benign_test_rows": 1000,
        "n_benign_incorrectly_flagged": 20,
    }
    (tmp_path / "error_analysis.json").write_text(json.dumps(error_analysis))
    (tmp_path / "per_class_metrics.csv").write_text(
        "class,precision,recall,f1,support\nBENIGN,0.99,0.98,0.985,900\nDDoS,0.9,0.5,0.64,100\n"
    )
    monkeypatch.setattr(config, "RESULTS_DIR", tmp_path)
    resp = client_with_model.get("/api/v1/model/error-analysis")
    assert resp.status_code == 200
    body = resp.json()
    assert body["worst_recall_attack_classes"][0]["class"] == "Infiltration"
    assert body["most_confused_pairs"][0]["count"] == 3
    assert len(body["per_class"]) == 2
    assert body["per_class"][1]["class"] == "DDoS"


def test_soc_summary_reports_llm_unavailable_gracefully(client_with_model, monkeypatch):
    # No Ollama instance is running in the test environment - the endpoint
    # must degrade gracefully (never raise) and say so explicitly.
    summary = {
        "total_events": 10, "anomaly_count": 2, "anomaly_rate": 0.2,
        "attack_counts": {"DDoS": 2}, "severity_counts": {"Critical": 2},
    }
    resp = client_with_model.post("/api/v1/soc-summary", json={"summary": summary})
    assert resp.status_code == 200
    body = resp.json()
    assert body["llm_available"] is False
    assert "LLM unavailable" in body["report"]


def test_soc_summary_accepts_flagged_incidents(client_with_model, monkeypatch):
    # The prompt sent to the (mocked) LLM should reference the specific
    # flagged incident, not just the aggregate counts.
    captured = {}

    def fake_ask_ollama(prompt, model=None, timeout=120):
        captured["prompt"] = prompt
        return "## EXECUTIVE SUMMARY\nfake report"

    monkeypatch.setattr("backend.main.ask_ollama", fake_ask_ollama)

    summary = {
        "total_events": 10, "anomaly_count": 1, "anomaly_rate": 0.1,
        "attack_counts": {"DDoS": 1}, "severity_counts": {"Critical": 1},
    }
    incidents = [{"index": 3, "attack_type": "DDoS", "severity": "Critical",
                  "confidence": 0.91, "anomaly_score": -0.4}]
    resp = client_with_model.post(
        "/api/v1/soc-summary",
        json={"summary": summary, "flagged_incidents": incidents},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["llm_available"] is True
    assert "row 3" in captured["prompt"]
    assert "DDoS" in captured["prompt"]
