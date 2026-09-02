"""Tests for ml/evaluation/evaluate.py's threshold sweep and error-analysis
helpers, using a tiny synthetic fitted IsolationForest - no CICIDS data or
trained artifact needed."""
import numpy as np
import pytest
from sklearn.ensemble import IsolationForest

from ml.evaluation.evaluate import sweep_iso_threshold


@pytest.fixture
def fitted_iso():
    rng = np.random.RandomState(0)
    benign = rng.normal(0, 1, size=(300, 4))
    return IsolationForest(n_estimators=50, random_state=0).fit(benign)


def test_sweep_writes_threshold_analysis_csv(fitted_iso, tmp_path):
    rng = np.random.RandomState(1)
    X_val = np.vstack([rng.normal(0, 1, size=(100, 4)), rng.normal(6, 1, size=(30, 4))])
    y_val = np.array([0] * 100 + [1] * 30)

    result = sweep_iso_threshold(fitted_iso, X_val, y_val, tmp_path, n_points=51)

    csv_path = tmp_path / "threshold_analysis.csv"
    assert csv_path.exists()
    lines = csv_path.read_text().strip().splitlines()
    assert len(lines) == 52  # header + 51 rows
    assert "threshold" in lines[0] and "precision" in lines[0] and "recall" in lines[0]


def test_sweep_chosen_threshold_beats_or_matches_default_on_separable_data(fitted_iso, tmp_path):
    # Attacks are far out-of-distribution (mean 6 vs benign mean 0), so a
    # well-chosen threshold should recover most of them.
    rng = np.random.RandomState(1)
    X_val = np.vstack([rng.normal(0, 1, size=(200, 4)), rng.normal(6, 1, size=(60, 4))])
    y_val = np.array([0] * 200 + [1] * 60)

    result = sweep_iso_threshold(fitted_iso, X_val, y_val, tmp_path)

    assert result["chosen_metrics"]["f1"] >= result["sklearn_default_threshold_baseline"]["f1"]
    assert result["n_validation_rows"] == 260
    assert result["n_validation_attack_rows"] == 60
    assert "methodology" in result and "validation split" in result["methodology"]


def test_sweep_handles_no_attacks_in_validation_gracefully(fitted_iso, tmp_path):
    rng = np.random.RandomState(1)
    X_val = rng.normal(0, 1, size=(50, 4))
    y_val = np.zeros(50, dtype=int)
    result = sweep_iso_threshold(fitted_iso, X_val, y_val, tmp_path)
    assert result["n_validation_attack_rows"] == 0
    assert result["chosen_metrics"]["recall"] == 0.0
