"""
Reproducible evaluation of the two-stage detection pipeline.

Produces THREE distinct views, because they answer different questions and
conflating them is how projects end up with inflated, indefensible numbers:

  1. End-to-end pipeline metrics: what the app actually outputs (IsolationForest
     gate -> RandomForest classification) compared against ground truth, across
     all classes (BENIGN + every attack type). This is the headline number.
  2. Binary anomaly-detection metrics: IsolationForest alone, benign vs attack,
     ignoring attack sub-type. Answers "how good is the anomaly gate itself?"
  3. Attack-classification metrics: RandomForest alone, evaluated only on rows
     that are truly attacks, ignoring whether IsolationForest would have caught
     them. Answers "given something was flagged, how good is the sub-type call?"

All numbers here are computed from the actual fitted models against a
held-out test split - nothing is hard-coded.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.metrics import (
    ConfusionMatrixDisplay,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

logger = logging.getLogger(__name__)


def evaluate_pipeline(iso_forest, rf_clf, X_test, y_test, benign_label: str, results_dir: Path) -> dict:
    results_dir = Path(results_dir)
    results_dir.mkdir(parents=True, exist_ok=True)

    y_test_binary = (y_test != benign_label).astype(int)  # 1 = attack

    # ---- Stage 1 alone: binary anomaly detection ----
    iso_pred_raw = iso_forest.predict(X_test)  # 1 = normal, -1 = anomaly
    iso_pred_binary = (iso_pred_raw == -1).astype(int)

    binary_metrics = {
        "precision": float(precision_score(y_test_binary, iso_pred_binary, zero_division=0)),
        "recall": float(recall_score(y_test_binary, iso_pred_binary, zero_division=0)),
        "f1": float(f1_score(y_test_binary, iso_pred_binary, zero_division=0)),
        "confusion_matrix": confusion_matrix(y_test_binary, iso_pred_binary).tolist(),
        "labels": ["benign", "attack"],
    }
    logger.info("IsolationForest binary detection: precision=%.4f recall=%.4f f1=%.4f",
                binary_metrics["precision"], binary_metrics["recall"], binary_metrics["f1"])

    # ---- Stage 2 alone: attack-type classification on TRUE attack rows ----
    attack_mask = y_test_binary == 1
    if attack_mask.sum() > 0:
        rf_pred_on_attacks = rf_clf.predict(X_test[attack_mask])
        rf_report = classification_report(
            y_test[attack_mask], rf_pred_on_attacks, output_dict=True, zero_division=0
        )
    else:
        rf_report = {}

    # ---- End-to-end pipeline: what the app actually does ----
    final_pred = np.full(len(y_test), benign_label, dtype=object)
    flagged = iso_pred_binary == 1
    if flagged.sum() > 0:
        final_pred[flagged] = rf_clf.predict(X_test[flagged])

    labels_sorted = sorted(set(y_test.tolist()) | set(final_pred.tolist()))
    e2e_report = classification_report(
        y_test, final_pred, labels=labels_sorted, output_dict=True, zero_division=0
    )
    cm = confusion_matrix(y_test, final_pred, labels=labels_sorted)

    with open(results_dir / "classification_report.txt", "w") as f:
        f.write("=== End-to-end pipeline (IsolationForest -> RandomForest) ===\n")
        f.write(classification_report(y_test, final_pred, labels=labels_sorted, zero_division=0))
        f.write("\n\n=== RandomForest on true-attack rows only ===\n")
        if attack_mask.sum() > 0:
            f.write(classification_report(y_test[attack_mask], rf_pred_on_attacks, zero_division=0))
        else:
            f.write("No attack rows in test set.\n")

    fig, ax = plt.subplots(figsize=(max(8, len(labels_sorted) * 0.9), max(6, len(labels_sorted) * 0.8)))
    disp = ConfusionMatrixDisplay(confusion_matrix=cm, display_labels=labels_sorted)
    disp.plot(ax=ax, xticks_rotation=75, colorbar=False, cmap="Blues")
    plt.title("As.Tr.Id — End-to-end confusion matrix (test set)")
    plt.tight_layout()
    fig.savefig(results_dir / "confusion_matrix.png", dpi=150)
    plt.close(fig)

    metrics = {
        "n_test_rows": int(len(y_test)),
        "n_attack_rows_test": int(attack_mask.sum()),
        "n_benign_rows_test": int((~attack_mask).sum()),
        "class_labels": labels_sorted,
        "end_to_end": {
            "accuracy": e2e_report["accuracy"],
            "macro_avg": e2e_report["macro avg"],
            "weighted_avg": e2e_report["weighted avg"],
            "per_class": {k: v for k, v in e2e_report.items()
                          if k not in ("accuracy", "macro avg", "weighted avg")},
            "confusion_matrix": cm.tolist(),
        },
        "isolation_forest_binary_detection": binary_metrics,
        "random_forest_on_true_attacks_only": rf_report,
    }
    return metrics
