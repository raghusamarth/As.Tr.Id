"""Tests for ml/preprocessing/preprocess.py using small synthetic CSVs -
no dependency on the real (large) CICIDS dataset."""
import numpy as np
import pandas as pd
import pytest

from ml.preprocessing.preprocess import (
    BENIGN_LABEL,
    LABEL_COLUMN,
    _load_and_clean_single_csv,
    get_feature_columns,
    load_and_clean_csvs,
)


def _write_csv(tmp_path, name, rows):
    df = pd.DataFrame(rows)
    path = tmp_path / name
    df.to_csv(path, index=False)
    return path


def test_clean_strips_whitespace_from_columns(tmp_path):
    path = _write_csv(tmp_path, "a.csv", [
        {" Destination Port": 80, " Flow Duration": 100, " Label": "BENIGN"},
        {" Destination Port": 443, " Flow Duration": 200, " Label": "BENIGN"},
    ])
    df = _load_and_clean_single_csv(path)
    assert "Destination Port" in df.columns
    assert " Destination Port" not in df.columns
    assert LABEL_COLUMN in df.columns


def test_clean_drops_inf_and_nan_rows(tmp_path):
    path = _write_csv(tmp_path, "a.csv", [
        {"Flow Bytes/s": np.inf, "Flow Duration": 1, "Label": "BENIGN"},
        {"Flow Bytes/s": 5.0, "Flow Duration": 2, "Label": "BENIGN"},
        {"Flow Bytes/s": np.nan, "Flow Duration": 3, "Label": "BENIGN"},
    ])
    df = _load_and_clean_single_csv(path)
    assert len(df) == 1
    assert df.iloc[0]["Flow Bytes/s"] == 5.0


def test_clean_normalizes_mojibake_label(tmp_path):
    path = _write_csv(tmp_path, "a.csv", [
        {"Flow Duration": 1, "Label": "Web Attack � Brute Force"},
        {"Flow Duration": 2, "Label": "  BENIGN  "},
    ])
    df = _load_and_clean_single_csv(path)
    labels = set(df[LABEL_COLUMN].astype(str))
    assert BENIGN_LABEL in labels
    assert any("Brute Force" in l and "�" not in l for l in labels)


def test_clean_drops_duplicates_within_file(tmp_path):
    row = {"Flow Duration": 1, "Label": "BENIGN"}
    path = _write_csv(tmp_path, "a.csv", [row, row, row])
    df = _load_and_clean_single_csv(path)
    assert len(df) == 1


def test_load_and_clean_csvs_concatenates_and_dedupes_across_files(tmp_path):
    row = {"Flow Duration": 1, "Label": "BENIGN"}
    p1 = _write_csv(tmp_path, "a.csv", [row, {"Flow Duration": 2, "Label": "DDoS"}])
    p2 = _write_csv(tmp_path, "b.csv", [row, {"Flow Duration": 3, "Label": "PortScan"}])
    df = load_and_clean_csvs([p1, p2])
    # the duplicate benign row (same in both files) should be collapsed once
    assert len(df) == 3
    assert set(df[LABEL_COLUMN].astype(str)) == {"BENIGN", "DDoS", "PortScan"}


def test_get_feature_columns_excludes_label():
    df = pd.DataFrame({"a": [1], "b": [2], LABEL_COLUMN: ["BENIGN"]})
    cols = get_feature_columns(df)
    assert LABEL_COLUMN not in cols
    assert set(cols) == {"a", "b"}


def test_load_and_clean_csvs_raises_without_label_column(tmp_path):
    path = _write_csv(tmp_path, "a.csv", [{"Flow Duration": 1}])
    with pytest.raises(ValueError, match="Label"):
        load_and_clean_csvs([path])
