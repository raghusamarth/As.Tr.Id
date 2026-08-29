"""
Data loading and cleaning for the CICIDS2017-based network intrusion dataset.

This module is intentionally free of any scikit-learn *fitted* state - it only
knows how to turn raw CICIDS CSVs (or a single live flow dict) into a clean,
well-typed DataFrame. Fitting/applying the scaler lives in ml/inference and
ml/training, since "clean" and "transformed" are different concerns.

Memory note: CICIDS2017's 8 day-files total ~2.8M rows / ~850MB as CSV. This
container has a hard memory cap well below what naive "load everything, then
clean" pandas code needs (multiple full-size intermediate copies stack up
fast). Every file is therefore cleaned and downcast to float32 BEFORE
concatenation, and intermediates are dropped explicitly.
"""
from __future__ import annotations

import gc
import logging
from pathlib import Path

import numpy as np
import pandas as pd

logger = logging.getLogger(__name__)

LABEL_COLUMN = "Label"
BENIGN_LABEL = "BENIGN"


def _clean_label(series: pd.Series) -> pd.Series:
    return (
        series.astype(str)
        .str.strip()
        .str.replace("�", "-", regex=False)  # mojibake em-dash -> '-'
        .str.replace(r"\s+", " ", regex=True)
    )


def _load_and_clean_single_csv(path: Path) -> pd.DataFrame:
    logger.info("Loading %s", path.name)
    df = pd.read_csv(path, low_memory=False)
    df.columns = [c.strip() for c in df.columns]

    if LABEL_COLUMN not in df.columns:
        raise ValueError(f"{path.name}: expected a '{LABEL_COLUMN}' column, found {list(df.columns)}")

    df[LABEL_COLUMN] = _clean_label(df[LABEL_COLUMN])

    feature_cols = [c for c in df.columns if c != LABEL_COLUMN]
    for c in feature_cols:
        df[c] = pd.to_numeric(df[c], errors="coerce").astype(np.float32)
    df[feature_cols] = df[feature_cols].replace([np.inf, -np.inf], np.nan)

    before = len(df)
    df = df.dropna(subset=feature_cols)
    n_dropped_na = before - len(df)

    before = len(df)
    df = df.drop_duplicates()
    n_dropped_dup = before - len(df)

    df[LABEL_COLUMN] = df[LABEL_COLUMN].astype("category")
    df = df.reset_index(drop=True)

    logger.info(
        "%s: %d rows kept (dropped %d inf/NaN, %d in-file duplicates)",
        path.name, len(df), n_dropped_na, n_dropped_dup,
    )
    return df


def load_and_clean_csvs(paths: list[Path]) -> pd.DataFrame:
    """
    Load, clean, and concatenate multiple CICIDS day-CSVs into one DataFrame.
    Each file is cleaned and downcast BEFORE concatenation to keep peak memory
    bounded regardless of how many files are passed in.
    """
    frames = []
    for p in paths:
        frames.append(_load_and_clean_single_csv(Path(p)))
        gc.collect()

    df = pd.concat(frames, ignore_index=True)
    del frames
    gc.collect()

    before = len(df)
    df = df.drop_duplicates()
    logger.info("Dropped %d cross-file duplicate rows", before - len(df))

    df[LABEL_COLUMN] = df[LABEL_COLUMN].astype(str).astype("category")
    df = df.reset_index(drop=True)
    logger.info("Final cleaned dataset: %d rows, %d classes", len(df), df[LABEL_COLUMN].nunique())
    return df


def get_feature_columns(df: pd.DataFrame) -> list[str]:
    """All columns except the label - the exact feature contract for the model."""
    return [c for c in df.columns if c != LABEL_COLUMN]
