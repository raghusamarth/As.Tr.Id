"""API tests. Uses a synthetic in-memory model (via monkeypatch) so these run
fast and don't depend on the real trained artifact being present on disk -
that keeps `pytest` green even before `python -m ml.training.train` has run.
"""
import numpy as np
import pytest
from fastapi.testclient import TestClient
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler

import backend.main as main
from backend.service import DetectionService
from ml.inference.detector import Detector

FEATURE_COLUMNS = ["Destination Port", "Flow Duration", "Total Fwd Packets"]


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
    assert resp.json() == {"status": "ok", "model_loaded": True}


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
