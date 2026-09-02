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

Also produces two smaller, equally important artifacts:
  - results/per_class_metrics.csv: precision/recall/F1/support per class,
    sorted worst-recall-first, so the weakest classes are the first thing
    anyone opening the file sees.
  - results/error_analysis.json: which attack classes are hardest to catch,
    which pairs of classes get confused for each other, and the benign
    false-positive rate. "84.9% accuracy" says nothing about *where* the
    other 15% comes from; this file answers that.
"""
from __future__ import annotations

import csv
import json
import logging
from collections import defaultdict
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


def sweep_iso_threshold(
    iso_forest, X_val: np.ndarray, y_val_binary: np.ndarray, results_dir: Path, n_points: int = 201
) -> dict:
    """
    Sweep a decision_function() cutoff for an ALREADY-FITTED IsolationForest
    against a validation split.

    Why sweep the threshold instead of refitting with different
    `contamination` values: sklearn's IsolationForest.predict() just applies
    `decision_function(X) < 0` using an internal offset_ derived from
    `contamination` at fit time - contamination doesn't change the forest
    itself, only where that cutoff sits on a score axis that's already fixed
    once the trees are built. So a full threshold sweep is one fit +
    thousands of cheap comparisons, not N fits.

    Critically, X_val/y_val_binary must be a split the forest was NOT fitted
    on, and must NOT be the final held-out test set - that set is scored
    exactly once, after this function has already picked a threshold.
    """
    scores = iso_forest.decision_function(X_val)  # higher = more "normal"
    lo, hi = float(scores.min()), float(scores.max())
    thresholds = np.linspace(lo, hi, n_points)

    rows = []
    best = None
    for t in thresholds:
        pred = (scores < t).astype(int)  # 1 = flagged anomalous
        tp = int(((pred == 1) & (y_val_binary == 1)).sum())
        fp = int(((pred == 1) & (y_val_binary == 0)).sum())
        tn = int(((pred == 0) & (y_val_binary == 0)).sum())
        fn = int(((pred == 0) & (y_val_binary == 1)).sum())
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
        row = {
            "threshold": float(t), "precision": precision, "recall": recall, "f1": f1,
            "true_positives": tp, "false_positives": fp, "true_negatives": tn, "false_negatives": fn,
        }
        rows.append(row)
        if best is None or f1 > best["f1"]:
            best = row

    results_dir = Path(results_dir)
    results_dir.mkdir(parents=True, exist_ok=True)
    with open(results_dir / "threshold_analysis.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    # sklearn's own default cutoff (offset_-adjusted decision_function < 0),
    # kept in the report as the "what contamination='auto' would have done"
    # baseline for comparison, not as something we tune against.
    default_row = min(rows, key=lambda r: abs(r["threshold"] - 0.0))

    logger.info(
        "Threshold sweep on %d validation rows (%d attack): chosen=%.4f (F1=%.4f, P=%.4f, R=%.4f) "
        "vs sklearn-default=%.4f (F1=%.4f, P=%.4f, R=%.4f)",
        len(y_val_binary), int(y_val_binary.sum()),
        best["threshold"], best["f1"], best["precision"], best["recall"],
        default_row["threshold"], default_row["f1"], default_row["precision"], default_row["recall"],
    )

    return {
        "chosen_threshold": best["threshold"],
        "chosen_metrics": best,
        "sklearn_default_threshold_baseline": default_row,
        "n_validation_rows": int(len(y_val_binary)),
        "n_validation_attack_rows": int(y_val_binary.sum()),
        "methodology": (
            "Threshold swept on a validation split carved out of the training data only "
            "(stratified 15% of the train split, disjoint from the IsolationForest fit rows "
            "and from the held-out test set). The chosen threshold maximizes F1 on this "
            "validation split. The held-out test set is only ever scored once, after the "
            "threshold is already fixed - see results/threshold_analysis.csv for the full "
            "precision/recall/F1 tradeoff curve, not just the one chosen point."
        ),
    }


def _write_per_class_and_error_analysis(
    y_test: np.ndarray, final_pred: np.ndarray, e2e_report: dict, benign_label: str, results_dir: Path
) -> dict:
    results_dir = Path(results_dir)

    rows = []
    for label, stats in e2e_report.items():
        if label in ("accuracy", "macro avg", "weighted avg"):
            continue
        rows.append({
            "class": label,
            "precision": stats["precision"],
            "recall": stats["recall"],
            "f1": stats["f1-score"],
            "support": int(stats["support"]),
        })
    rows.sort(key=lambda r: r["recall"])

    with open(results_dir / "per_class_metrics.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["class", "precision", "recall", "f1", "support"])
        writer.writeheader()
        writer.writerows(rows)

    attack_rows = [r for r in rows if r["class"] != benign_label and r["support"] > 0]
    worst_recall = sorted(attack_rows, key=lambda r: r["recall"])[:5]

    confusions: dict[tuple[str, str], int] = defaultdict(int)
    mismatched = y_test != final_pred
    for t, p in zip(y_test[mismatched], final_pred[mismatched], strict=True):
        confusions[(str(t), str(p))] += 1
    top_confusions = sorted(confusions.items(), key=lambda kv: -kv[1])[:10]

    benign_mask = y_test == benign_label
    n_benign = int(benign_mask.sum())
    n_benign_flagged = int(((final_pred != benign_label) & benign_mask).sum())

    error_analysis = {
        "worst_recall_attack_classes": [
            {"class": r["class"], "recall": r["recall"], "support": r["support"]} for r in worst_recall
        ],
        "most_confused_pairs": [
            {"true_label": t, "predicted_label": p, "count": c} for (t, p), c in top_confusions
        ],
        "benign_false_positive_rate": (n_benign_flagged / n_benign) if n_benign else 0.0,
        "n_benign_test_rows": n_benign,
        "n_benign_incorrectly_flagged": n_benign_flagged,
    }
    with open(results_dir / "error_analysis.json", "w") as f:
        json.dump(error_analysis, f, indent=2, default=str)
    return error_analysis


def evaluate_pipeline(
    iso_forest, rf_clf, X_test, y_test, benign_label: str, results_dir: Path,
    iso_threshold: float | None = None,
) -> dict:
    """
    iso_threshold: if given, the anomaly gate uses
    `decision_function(X) < iso_threshold` (the value chosen by
    sweep_iso_threshold against a validation split). If None, falls back to
    IsolationForest's own .predict() - kept only so this function still works
    against older artifacts that don't carry a tuned threshold.
    """
    results_dir = Path(results_dir)
    results_dir.mkdir(parents=True, exist_ok=True)

    y_test_binary = (y_test != benign_label).astype(int)  # 1 = attack

    # ---- Stage 1 alone: binary anomaly detection ----
    anomaly_scores = iso_forest.decision_function(X_test)
    if iso_threshold is not None:
        iso_pred_binary = (anomaly_scores < iso_threshold).astype(int)
    else:
        iso_pred_raw = iso_forest.predict(X_test)  # 1 = normal, -1 = anomaly
        iso_pred_binary = (iso_pred_raw == -1).astype(int)

    binary_metrics = {
        "precision": float(precision_score(y_test_binary, iso_pred_binary, zero_division=0)),
        "recall": float(recall_score(y_test_binary, iso_pred_binary, zero_division=0)),
        "f1": float(f1_score(y_test_binary, iso_pred_binary, zero_division=0)),
        "confusion_matrix": confusion_matrix(y_test_binary, iso_pred_binary).tolist(),
        "labels": ["benign", "attack"],
        "threshold_used": iso_threshold,
    }
    logger.info("IsolationForest binary detection: precision=%.4f recall=%.4f f1=%.4f (threshold=%s)",
                binary_metrics["precision"], binary_metrics["recall"], binary_metrics["f1"], iso_threshold)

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

    error_analysis = _write_per_class_and_error_analysis(
        y_test, final_pred, e2e_report, benign_label, results_dir
    )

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
        "error_analysis": error_analysis,
    }
    return metrics
