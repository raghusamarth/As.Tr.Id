"""
Train the As.Tr.Id detection pipeline from raw CICIDS2017 CSVs.

Two-stage design, matching the app's actual runtime flow:
  1. IsolationForest, trained on BENIGN-only traffic, learns what "normal"
     looks like and flags anomalies.
  2. RandomForestClassifier, trained on ATTACK-only traffic, classifies the
     specific attack type once something has been flagged anomalous.

IMPORTANT: unlike the original artifact, the Label column is NEVER included
in the feature matrix. It is only used as the training target. This fixes a
data-leakage bug in the original model where the ground-truth label was
one-hot-encoded and fed back in as an input feature.

Usage:
    python -m ml.training.train --data-dir data/ --output-dir ml/models/
"""
from __future__ import annotations

import argparse
import gc
import json
import logging
import pickle
import platform
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from sklearn.metrics import f1_score, precision_score, recall_score

from ml.evaluation.evaluate import evaluate_pipeline, sweep_iso_threshold
from ml.preprocessing.preprocess import (
    BENIGN_LABEL,
    LABEL_COLUMN,
    get_feature_columns,
    load_and_clean_csvs,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)

RANDOM_STATE = 42


def train(data_dir: Path, output_dir: Path, results_dir: Path, sample_frac: float | None = None) -> dict:
    csv_paths = sorted(data_dir.glob("*.csv"))
    if not csv_paths:
        raise FileNotFoundError(f"No CSV files found in {data_dir}")
    logger.info("Found %d CSV files: %s", len(csv_paths), [p.name for p in csv_paths])

    df = load_and_clean_csvs(csv_paths)
    gc.collect()

    if sample_frac is not None:
        df = df.groupby(LABEL_COLUMN, group_keys=False, observed=True).sample(
            frac=sample_frac, random_state=RANDOM_STATE
        ).reset_index(drop=True)
        logger.info("Subsampled to %d rows (sample_frac=%s)", len(df), sample_frac)
        gc.collect()

    feature_columns = get_feature_columns(df)
    logger.info("%d feature columns, %d rows, %d classes",
                len(feature_columns), len(df), df[LABEL_COLUMN].nunique())
    logger.info("Label distribution:\n%s", df[LABEL_COLUMN].value_counts())

    train_df, test_df = train_test_split(
        df, test_size=0.2, random_state=RANDOM_STATE, stratify=df[LABEL_COLUMN]
    )
    del df
    logger.info("Train: %d rows, Test: %d rows", len(train_df), len(test_df))

    # ---- Further split train into fit/validation, for threshold tuning ----
    # The validation split exists ONLY to pick the IsolationForest decision
    # threshold. It is disjoint from the rows the forest is fit on and from
    # the held-out test set, so the test set is never touched until the
    # threshold is already fixed - see ml/evaluation/evaluate.sweep_iso_threshold.
    fit_df, val_df = train_test_split(
        train_df, test_size=0.15, random_state=RANDOM_STATE, stratify=train_df[LABEL_COLUMN]
    )
    logger.info("Train further split: fit=%d rows, validation=%d rows", len(fit_df), len(val_df))

    # ---- Fit scaler on ALL training features (no label leakage) ----
    scaler = StandardScaler()
    X_train_all = scaler.fit_transform(train_df[feature_columns]).astype(np.float32)
    X_fit_only = scaler.transform(fit_df[feature_columns]).astype(np.float32)
    X_val = scaler.transform(val_df[feature_columns]).astype(np.float32)
    y_val_binary = (val_df[LABEL_COLUMN].to_numpy() != BENIGN_LABEL).astype(int)

    is_benign_train = (train_df[LABEL_COLUMN] == BENIGN_LABEL).to_numpy()
    is_benign_fit_only = (fit_df[LABEL_COLUMN] == BENIGN_LABEL).to_numpy()
    y_train_labels = train_df[LABEL_COLUMN].to_numpy()
    train_label_counts = train_df[LABEL_COLUMN].value_counts()
    test_label_counts = test_df[LABEL_COLUMN].value_counts()
    n_train, n_test = len(train_df), len(test_df)
    del train_df, fit_df, val_df
    gc.collect()

    # ---- Threshold search: fit a scout IsolationForest on the fit-only
    # rows, sweep its decision_function against the validation split, and
    # pick the threshold that maximizes F1 there. ----
    logger.info("Fitting scout IsolationForest on %d fit-only benign rows for threshold search",
                is_benign_fit_only.sum())
    scout_iso = IsolationForest(
        n_estimators=200, contamination="auto", random_state=RANDOM_STATE, n_jobs=-1,
    )
    scout_iso.fit(X_fit_only[is_benign_fit_only])
    threshold_analysis = sweep_iso_threshold(scout_iso, X_val, y_val_binary, results_dir)
    chosen_threshold = threshold_analysis["chosen_threshold"]
    logger.info("Chosen IsolationForest threshold: %.4f", chosen_threshold)
    del scout_iso, X_fit_only, X_val
    gc.collect()

    # ---- Stage 1 (final): IsolationForest on ALL benign training traffic ----
    # Same hyperparameters as the scout, refit on fit+validation combined
    # (i.e. the full train split) so the shipped model uses every available
    # benign row - the validation split's only special treatment was
    # picking chosen_threshold above, not being excluded from the final fit.
    logger.info("Training final IsolationForest on %d benign rows", is_benign_train.sum())
    iso_forest = IsolationForest(
        n_estimators=200,
        contamination="auto",
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )
    iso_forest.fit(X_train_all[is_benign_train])

    # ---- Stage 2: RandomForest on attack-only training traffic ----
    attack_mask_train = ~is_benign_train
    X_train_attacks = X_train_all[attack_mask_train]
    y_train_attacks = y_train_labels[attack_mask_train]
    del X_train_all
    gc.collect()
    logger.info("Training RandomForest on %d attack rows across %d classes",
                len(y_train_attacks), len(np.unique(y_train_attacks)))
    rf_clf = RandomForestClassifier(
        n_estimators=300,
        class_weight="balanced",
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )
    rf_clf.fit(X_train_attacks, y_train_attacks)

    attack_classes = sorted(rf_clf.classes_.tolist())

    artifacts = {
        "feature_columns": feature_columns,
        "scaler": scaler,
        "iso_forest": iso_forest,
        "iso_threshold": chosen_threshold,
        "rf_clf": rf_clf,
        "attack_classes": attack_classes,
        "label_col": LABEL_COLUMN,
        "benign_label": BENIGN_LABEL,
        "metadata": {
            "sklearn_version": sklearn.__version__,
            "python_version": platform.python_version(),
            "n_train_rows": int(n_train),
            "n_test_rows": int(n_test),
            "n_features": len(feature_columns),
            "source_files": [p.name for p in csv_paths],
            "random_state": RANDOM_STATE,
            "iso_threshold": chosen_threshold,
            "label_distribution_full": train_label_counts.add(
                test_label_counts, fill_value=0
            ).astype(int).to_dict(),
        },
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    artifact_path = output_dir / "network_ids_model.pkl"
    with open(artifact_path, "wb") as f:
        pickle.dump(artifacts, f)
    logger.info("Saved artifact to %s", artifact_path)

    # ---- Evaluation on held-out test set (never seen during fit or during
    # threshold selection) - scored exactly once, with the tuned threshold ----
    X_test = scaler.transform(test_df[feature_columns]).astype(np.float32)
    y_test = test_df[LABEL_COLUMN].to_numpy()
    del test_df
    gc.collect()

    metrics = evaluate_pipeline(
        iso_forest=iso_forest,
        rf_clf=rf_clf,
        X_test=X_test,
        y_test=y_test,
        benign_label=BENIGN_LABEL,
        results_dir=results_dir,
        iso_threshold=chosen_threshold,
    )

    # Also report what sklearn's own contamination="auto" .predict() cutoff
    # would have scored on this exact same test set, so the improvement (or
    # lack of one) from tuning the threshold is an honest side-by-side
    # rather than a claim without a baseline.
    y_test_binary = (y_test != BENIGN_LABEL).astype(int)
    auto_pred_binary = (iso_forest.predict(X_test) == -1).astype(int)
    baseline_binary_metrics = {
        "precision": float(precision_score(y_test_binary, auto_pred_binary, zero_division=0)),
        "recall": float(recall_score(y_test_binary, auto_pred_binary, zero_division=0)),
        "f1": float(f1_score(y_test_binary, auto_pred_binary, zero_division=0)),
        "threshold_used": None,
        "note": "sklearn contamination='auto' .predict() cutoff, same fitted forest, same test set",
    }
    logger.info("Baseline (contamination='auto') on test set: precision=%.4f recall=%.4f f1=%.4f",
                baseline_binary_metrics["precision"], baseline_binary_metrics["recall"], baseline_binary_metrics["f1"])

    metrics["isolation_forest_binary_detection_baseline_auto"] = baseline_binary_metrics
    metrics["threshold_analysis"] = threshold_analysis
    metrics["artifact_path"] = str(artifact_path)
    metrics["metadata"] = artifacts["metadata"]

    results_dir.mkdir(parents=True, exist_ok=True)
    with open(results_dir / "metrics.json", "w") as f:
        json.dump(metrics, f, indent=2, default=str)
    logger.info("Saved metrics to %s", results_dir / "metrics.json")

    return metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=Path("data"))
    parser.add_argument("--output-dir", type=Path, default=Path("ml/models"))
    parser.add_argument("--results-dir", type=Path, default=Path("results"))
    parser.add_argument("--sample-frac", type=float, default=None,
                         help="Optional per-class subsample fraction (0-1) to speed up local runs")
    args = parser.parse_args()
    train(args.data_dir, args.output_dir, args.results_dir, args.sample_frac)


if __name__ == "__main__":
    main()
