"""Tests for ml/inference/detector.py.

Uses a tiny synthetic model artifact (not the real trained one) so these run
fast and don't depend on the multi-hundred-MB CICIDS dataset being present.
The real trained artifact is exercised separately by test_api.py's
integration tests, skipped automatically if it hasn't been trained yet.
"""
import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler

from ml.inference.detector import Detector, DetectionResult, load_model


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
        metadata={"note": "synthetic test model"},
    )


def test_load_model_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_model(tmp_path / "does_not_exist.pkl")


def test_predict_on_benign_like_input_is_not_anomaly():
    detector = _make_toy_detector()
    flow = {c: 0.0 for c in FEATURE_COLUMNS}
    result = detector.predict(flow)
    assert isinstance(result, DetectionResult)
    assert result.is_anomaly is False
    assert result.attack_type == "BENIGN"
    assert result.confidence is None


def test_predict_on_attack_like_input_is_anomaly_with_confidence():
    detector = _make_toy_detector()
    flow = {c: 8.0 for c in FEATURE_COLUMNS}
    result = detector.predict(flow)
    assert result.is_anomaly is True
    assert result.attack_type in {"DDoS", "PortScan"}
    assert result.confidence is not None
    assert 0.0 <= result.confidence <= 1.0


def test_preprocess_fills_missing_columns_with_zero():
    detector = _make_toy_detector()
    df = pd.DataFrame([{"Destination Port": 80}])  # missing 2 of 3 feature cols
    X = detector.preprocess(df)
    assert X.shape == (1, len(FEATURE_COLUMNS))


def test_predict_df_returns_one_result_per_row():
    detector = _make_toy_detector()
    df = pd.DataFrame([{c: 0.0 for c in FEATURE_COLUMNS} for _ in range(5)])
    results = detector.predict_df(df)
    assert len(results) == 5
    assert all(isinstance(r, DetectionResult) for r in results)


def test_model_info_includes_metadata():
    detector = _make_toy_detector()
    info = detector.model_info()
    assert info["n_features"] == len(FEATURE_COLUMNS)
    assert info["attack_classes"] == ["DDoS", "PortScan"]
    assert info["note"] == "synthetic test model"
