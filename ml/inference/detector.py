"""
Central prediction interface for As.Tr.Id.

Everything that used to live scattered across streamlit_app.py (model
loading, preprocessing, the two-stage anomaly->classification call) is
consolidated here behind one class, so the Streamlit UI, the FastAPI backend,
and tests all call the exact same code path - no duplicated ML logic.
"""
from __future__ import annotations

import logging
import pickle
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

logger = logging.getLogger(__name__)


TOP_K_EXPLAIN = 3


@dataclass
class DetectionResult:
    is_anomaly: bool
    attack_type: str
    confidence: float | None
    anomaly_score: float
    top_features: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "is_anomaly": self.is_anomaly,
            "attack_type": self.attack_type,
            "confidence": self.confidence,
            "anomaly_score": self.anomaly_score,
            "top_features": self.top_features,
        }


def load_model(model_path: str | Path) -> dict:
    """Load the pickled artifact dict produced by ml.training.train.

    Security note: pickle.load() executes arbitrary code for a maliciously
    crafted file. That's an accepted risk here, not an oversight - MODEL_PATH
    is an operator-set config value (see config.py / .env.example) pointing
    at a locally-trained artifact, never a path derived from a request. No
    endpoint in backend/main.py lets a client upload or replace this file -
    /api/v1/scan only ever reads CSV rows with pandas, never a pickle.
    """
    model_path = Path(model_path)
    if not model_path.exists():
        raise FileNotFoundError(
            f"Model artifact not found at {model_path}. Run `python -m ml.training.train` first, "
            f"or point MODEL_PATH at an existing artifact."
        )
    with open(model_path, "rb") as f:
        artifacts = pickle.load(f)

    required_keys = {"feature_columns", "scaler", "iso_forest", "rf_clf"}
    missing = required_keys - artifacts.keys()
    if missing:
        raise ValueError(f"Model artifact at {model_path} is missing expected keys: {missing}")

    logger.info("Loaded model artifact from %s", model_path)
    return artifacts


@dataclass
class Detector:
    """Loads a trained artifact once and serves predictions."""

    feature_columns: list[str]
    scaler: Any
    iso_forest: Any
    rf_clf: Any
    benign_label: str = "BENIGN"
    attack_classes: list[str] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    model_path: str | None = None
    iso_threshold: float | None = None

    @classmethod
    def from_path(cls, model_path: str | Path) -> "Detector":
        artifacts = load_model(model_path)
        return cls(
            feature_columns=artifacts["feature_columns"],
            scaler=artifacts["scaler"],
            iso_forest=artifacts["iso_forest"],
            rf_clf=artifacts["rf_clf"],
            benign_label=artifacts.get("benign_label", "BENIGN"),
            attack_classes=artifacts.get("attack_classes", []),
            metadata=artifacts.get("metadata", {}),
            model_path=str(model_path),
            iso_threshold=artifacts.get("iso_threshold"),
        )

    def model_info(self) -> dict:
        return {
            "model_path": self.model_path,
            "n_features": len(self.feature_columns),
            "attack_classes": self.attack_classes,
            "benign_label": self.benign_label,
            "iso_threshold": self.iso_threshold,
            **self.metadata,
        }

    def _explain_row(self, x_row: np.ndarray) -> list[dict[str, Any]]:
        """
        Per-event explanation for one already-scaled row: the TOP_K_EXPLAIN
        feature columns with the largest |z-score|.

        This is defensible specifically because StandardScaler's output IS a
        z-score: X_scaled = (x - benign_train_mean) / benign_train_std. So the
        largest-magnitude values in a scaled row are, by construction, this
        specific flow's biggest deviations from normal training traffic - a
        genuine per-event explanation, not global feature importance applied
        to every row alike.

        What this does NOT explain: which features drove the RandomForest
        classifier's attack-type call, or feature interactions - only why the
        IsolationForest gate flagged the row as abnormal in the first place.
        A tool like SHAP could cover the classifier side too, but was left out
        here: computing SHAP values for a 300-tree RandomForest on every row
        of a 5,000-row scan is materially slower and adds a dependency for a
        portfolio-scale project - documented as a deliberate scope cut, not
        an oversight.
        """
        idx = np.argsort(-np.abs(x_row))[:TOP_K_EXPLAIN]
        return [
            {"feature": self.feature_columns[i], "z_score": round(float(x_row[i]), 3)}
            for i in idx
        ]

    def preprocess(self, df: pd.DataFrame) -> np.ndarray:
        """
        Apply the exact same preprocessing used at training time.
        Missing feature columns are filled with 0 (and logged, since a flow
        missing expected CICIDS fields is itself worth knowing about, not a
        silent no-op).
        """
        df = df.copy()
        missing_cols = [c for c in self.feature_columns if c not in df.columns]
        if missing_cols:
            logger.warning("Input is missing %d expected feature columns, filling with 0: %s",
                            len(missing_cols), missing_cols[:5])
            for c in missing_cols:
                df[c] = 0.0

        X = df[self.feature_columns].apply(pd.to_numeric, errors="coerce")
        X = X.replace([np.inf, -np.inf], np.nan).fillna(0.0)
        return self.scaler.transform(X)

    def predict_transformed(self, x_row: np.ndarray) -> DetectionResult:
        """
        Predict on an already-preprocessed (scaled) single row, shape (1, n_features).
        This is the core two-stage decision: IsolationForest gates, RandomForest
        classifies only when the gate fires. The LLM is never involved here -
        this function is the actual detection decision.

        For more than one row, use predict_batch_transformed instead - this
        method makes one model call per invocation, which is fine for a
        single live flow but far too slow in a loop (see predict_batch_transformed).
        """
        return self.predict_batch_transformed(x_row)[0]

    def predict_batch_transformed(self, X: np.ndarray) -> list[DetectionResult]:
        """
        Predict on an already-preprocessed (scaled) batch, shape (n_rows, n_features).

        This is the same two-stage decision as predict_transformed, but makes
        exactly two model calls total (one IsolationForest batch call, one
        RandomForest batch call restricted to the rows the gate flagged)
        instead of one pair of calls per row. Calling predict_transformed in
        a Python loop over thousands of rows is dramatically slower than this
        - each sklearn call re-pays fixed per-call/parallelism overhead, which
        dominates once you're calling it hundreds of times.
        """
        n = X.shape[0]
        anomaly_scores = self.iso_forest.decision_function(X)  # shape (n,), higher = more normal

        if self.iso_threshold is not None:
            # Tuned cutoff from ml.evaluation.evaluate.sweep_iso_threshold,
            # selected on a validation split - see results/threshold_analysis.csv.
            is_anomaly = anomaly_scores < self.iso_threshold
        else:
            # Older artifact with no tuned threshold: fall back to
            # IsolationForest's own contamination-derived .predict() cutoff.
            iso_pred = self.iso_forest.predict(X)  # 1 = normal, -1 = anomaly
            is_anomaly = iso_pred == -1

        attack_types = np.full(n, self.benign_label, dtype=object)
        confidences: list[float | None] = [None] * n
        top_features: list[list[dict[str, Any]]] = [[] for _ in range(n)]

        anomaly_idx = np.where(is_anomaly)[0]
        if len(anomaly_idx) > 0:
            X_anom = X[anomaly_idx]
            if hasattr(self.rf_clf, "predict_proba"):
                probs = self.rf_clf.predict_proba(X_anom)
                best_idx = np.argmax(probs, axis=1)
                for j, row_i in enumerate(anomaly_idx):
                    attack_types[row_i] = str(self.rf_clf.classes_[best_idx[j]])
                    confidences[row_i] = float(probs[j, best_idx[j]])
            else:
                preds = self.rf_clf.predict(X_anom)
                for j, row_i in enumerate(anomaly_idx):
                    attack_types[row_i] = str(preds[j])
            for row_i in anomaly_idx:
                top_features[row_i] = self._explain_row(X[row_i])

        return [
            DetectionResult(
                is_anomaly=bool(is_anomaly[i]),
                attack_type=str(attack_types[i]),
                confidence=confidences[i],
                anomaly_score=float(anomaly_scores[i]),
                top_features=top_features[i],
            )
            for i in range(n)
        ]

    def predict(self, flow: dict) -> DetectionResult:
        """Predict on a single flow given as a dict of {feature_name: value}."""
        df = pd.DataFrame([flow])
        X = self.preprocess(df)
        return self.predict_batch_transformed(X)[0]

    def predict_df(self, df: pd.DataFrame) -> list[DetectionResult]:
        """Predict on every row of a DataFrame (e.g. an uploaded CICIDS CSV),
        batched into a small number of model calls rather than one per row."""
        X = self.preprocess(df)
        return self.predict_batch_transformed(X)
