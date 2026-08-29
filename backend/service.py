"""Detection service: the thin layer between the API and ml/inference.

API -> DetectionService -> Detector -> (preprocess -> IsolationForest -> RandomForest)

Keeping this separate from api.py means the FastAPI layer never touches
scikit-learn objects directly, and the same service could be reused by a
CLI or a queue worker later without any API-specific code leaking in.
"""
from __future__ import annotations

import logging

from ml.inference.detector import Detector, DetectionResult

logger = logging.getLogger(__name__)

ATTACK_SEVERITY = {
    "DDoS": "Critical",
    "DoS Hulk": "High",
    "DoS GoldenEye": "High",
    "DoS Slowhttptest": "High",
    "DoS slowloris": "High",
    "PortScan": "Medium",
    "Bot": "Medium",
    "SSH-Patator": "Medium",
    "FTP-Patator": "Medium",
    "Web Attack - Brute Force": "Medium",
    "Web Attack - Sql Injection": "Critical",
    "Web Attack - XSS": "Medium",
    "Heartbleed": "Critical",
    "Infiltration": "Critical",
}


class DetectionService:
    def __init__(self, detector: Detector):
        self.detector = detector

    def _severity_for(self, result: DetectionResult) -> str:
        if not result.is_anomaly:
            return "None"
        return ATTACK_SEVERITY.get(result.attack_type, "Medium")

    def detect(self, flow: dict) -> dict:
        result = self.detector.predict(flow)
        return {**result.to_dict(), "severity": self._severity_for(result)}

    def detect_batch(self, flows: list[dict]) -> dict:
        results = []
        anomaly_count = 0
        for flow in flows:
            result = self.detector.predict(flow)
            if result.is_anomaly:
                anomaly_count += 1
            results.append({**result.to_dict(), "severity": self._severity_for(result)})
        return {"results": results, "total": len(results), "anomaly_count": anomaly_count}

    def model_info(self) -> dict:
        return self.detector.model_info()
