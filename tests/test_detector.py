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

from ml.inference.detector import DetectionResult, Detector, load_model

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


def test_anomalous_result_includes_top_features_explanation():
    detector = _make_toy_detector()
    flow = {c: 8.0 for c in FEATURE_COLUMNS}
    result = detector.predict(flow)
    assert result.is_anomaly is True
    assert 1 <= len(result.top_features) <= 3
    assert all({"feature", "z_score"} <= set(f.keys()) for f in result.top_features)
    assert all(f["feature"] in FEATURE_COLUMNS for f in result.top_features)


def test_benign_result_has_no_top_features():
    detector = _make_toy_detector()
    flow = {c: 0.0 for c in FEATURE_COLUMNS}
    result = detector.predict(flow)
    assert result.is_anomaly is False
    assert result.top_features == []


def test_iso_threshold_from_artifact_is_used_for_the_anomaly_decision():
    # The rule is is_anomaly = decision_function(X) < iso_threshold (lower
    # score = more abnormal), so a threshold far below every possible score
    # means nothing is ever flagged, and one far above every possible score
    # means everything is - proving the stored threshold, not .predict(),
    # is what actually drives the decision.
    detector = _make_toy_detector()
    detector.iso_threshold = -999.0
    flow = {c: 8.0 for c in FEATURE_COLUMNS}  # attack-like input
    result = detector.predict(flow)
    assert result.is_anomaly is False

    detector.iso_threshold = 999.0
    flow = {c: 0.0 for c in FEATURE_COLUMNS}  # benign-like input
    result = detector.predict(flow)
    assert result.is_anomaly is True


def test_detector_falls_back_to_predict_when_no_threshold_stored():
    detector = _make_toy_detector()
    assert detector.iso_threshold is None  # older-artifact shape
    flow = {c: 8.0 for c in FEATURE_COLUMNS}
    result = detector.predict(flow)
    assert result.is_anomaly is True  # still works via iso_forest.predict()
