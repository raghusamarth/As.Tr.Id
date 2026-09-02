"""Detection service: the thin layer between the API and ml/inference.

API -> DetectionService -> Detector -> (preprocess -> IsolationForest -> RandomForest)

Keeping this separate from api.py means the FastAPI layer never touches
scikit-learn objects directly, and the same service could be reused by a
CLI or a queue worker later without any API-specific code leaking in.
"""
from __future__ import annotations

import logging
from collections import defaultdict

import pandas as pd

from ml.inference.detector import DetectionResult, Detector

logger = logging.getLogger(__name__)

# Hard cap on rows processed per /api/v1/scan call, independent of whatever
# max_rows the client asks for. Protects a small/free-tier deployment from a
# huge upload turning into a multi-minute request.
MAX_SCAN_ROWS = 5000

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

    def scan_dataframe(self, df: pd.DataFrame, max_rows: int | None = None) -> dict:
        """Run detection over every row of an uploaded CICIDS-format CSV.

        This is a batch equivalent of the old Streamlit "radar scan" loop:
        same Detector.predict_transformed call per row, same severity
        mapping, same summary shape (attack_counts, severity_counts,
        anomaly_count) - just computed server-side in one request instead of
        row-by-row with a UI sleep() between each one. The frontend is free
        to animate revealing the returned rows for the same live-feed feel.
        """
        df = df.copy()
        df.columns = [str(c).strip() for c in df.columns]

        truncated = False
        limit = MAX_SCAN_ROWS if max_rows is None else min(max_rows, MAX_SCAN_ROWS)
        if limit is not None and len(df) > limit:
            df = df.iloc[:limit]
            truncated = True

        results = self.detector.predict_df(df)

        # Destination Port is the only real, always-present quasi-identifying
        # column in this dataset (no Source/Destination IP - see
        # backend/correlation.py) - captured per row so alerts can later be
        # grouped by it.
        dest_ports = None
        if "Destination Port" in df.columns:
            dest_ports = pd.to_numeric(df["Destination Port"], errors="coerce").reset_index(drop=True)

        rows = []
        attack_counts: dict[str, int] = defaultdict(int)
        severity_counts: dict[str, int] = defaultdict(int)
        anomaly_count = 0

        for i, result in enumerate(results):
            severity = self._severity_for(result)
            if result.is_anomaly:
                anomaly_count += 1
                attack_counts[result.attack_type] += 1
                severity_counts[severity] += 1
            dport = None
            if dest_ports is not None:
                v = dest_ports.iloc[i]
                if pd.notna(v):
                    dport = int(v)
            rows.append({
                "index": i,
                **result.to_dict(),
                "severity": severity,
                "destination_port": dport,
            })

        total = len(results)
        summary = {
            "total_events": total,
            "anomaly_count": anomaly_count,
            "anomaly_rate": (anomaly_count / total) if total else 0.0,
            "attack_counts": dict(attack_counts),
            "severity_counts": dict(severity_counts),
        }
        return {"rows": rows, "summary": summary, "truncated": truncated}
