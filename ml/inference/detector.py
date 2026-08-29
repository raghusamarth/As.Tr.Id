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


@dataclass
class DetectionResult:
    is_anomaly: bool
    attack_type: str
    confidence: float | None
    anomaly_score: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "is_anomaly": self.is_anomaly,
            "attack_type": self.attack_type,
            "confidence": self.confidence,
            "anomaly_score": self.anomaly_score,
        }


def load_model(model_path: str | Path) -> dict:
    """Load the pickled artifact dict produced by ml.training.train."""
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
        )

    def model_info(self) -> dict:
        return {
            "model_path": self.model_path,
            "n_features": len(self.feature_columns),
            "attack_classes": self.attack_classes,
            "benign_label": self.benign_label,
            **self.metadata,
        }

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
        """
        iso_pred = self.iso_forest.predict(x_row)[0]  # 1 = normal, -1 = anomaly
        anomaly_score = float(self.iso_forest.decision_function(x_row)[0])
        is_anomaly = bool(iso_pred == -1)

        attack_type = self.benign_label
        confidence = None
        if is_anomaly:
            if hasattr(self.rf_clf, "predict_proba"):
                probs = self.rf_clf.predict_proba(x_row)[0]
                best_idx = int(np.argmax(probs))
                attack_type = str(self.rf_clf.classes_[best_idx])
                confidence = float(probs[best_idx])
            else:
                attack_type = str(self.rf_clf.predict(x_row)[0])
                confidence = None

        return DetectionResult(
            is_anomaly=is_anomaly,
            attack_type=attack_type,
            confidence=confidence,
            anomaly_score=anomaly_score,
        )

    def predict(self, flow: dict) -> DetectionResult:
        """Predict on a single flow given as a dict of {feature_name: value}."""
        df = pd.DataFrame([flow])
        X = self.preprocess(df)
        return self.predict_transformed(X[0:1])

    def predict_df(self, df: pd.DataFrame) -> list[DetectionResult]:
        """Predict on every row of a DataFrame (e.g. an uploaded CICIDS CSV)."""
        X = self.preprocess(df)
        results = []
        for i in range(X.shape[0]):
            results.append(self.predict_transformed(X[i:i + 1]))
        return results
