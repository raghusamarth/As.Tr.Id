# As.Tr.Id — Autonomous Network Threat Detection

A two-stage network intrusion detection pipeline (IsolationForest anomaly gate
-> RandomForest attack classifier) trained on CICIDS2017, served through a
FastAPI backend and a Streamlit SOC-style dashboard, with an optional local
LLM (Ollama) as an analyst-assistance layer.

This README reflects the actual current state of the repository after a
Phase 1 (ML cleanup + retraining) and Phase 2 (backend) rebuild. It does not
describe planned features as if they exist — see **Known limitations** and
**Recommended next phases** at the bottom for what's deliberately not built
yet.

## What this is

The original prototype (`streamlit_app.py` + a single pickled model) had a
serious bug: the ground-truth attack label was being one-hot-encoded and fed
back into the model as an *input feature* — the model was trained partly on
the answer. This rebuild retrains the pipeline from the original CICIDS2017
CSVs with that leak removed, restructures the ML code into testable modules,
separates inference from the UI behind a FastAPI backend, and replaces
hard-coded, machine-specific paths with environment configuration.

## Architecture

```
                    CICIDS CSV upload
                           |
                           v
                  ml/preprocessing
              (clean, validate, scale)
                           |
                           v
                  ml/inference.Detector
        ┌──────────────────────────────────┐
        │  IsolationForest (benign-only)    │  <- anomaly gate
        │           |  anomaly?             │
        │           v                       │
        │  RandomForestClassifier            │  <- attack-type classifier
        │  (attack-only training data)      │
        └──────────────────────────────────┘
                           |
                 structured DetectionResult
                {is_anomaly, attack_type,
                 confidence, anomaly_score}
                    /                \
                   v                  v
          backend/ (FastAPI)   streamlit_app.py (UI)
                   |
                   v
        AI SOC Copilot (Ollama, local)
        explains/summarizes only —
        never makes the detection decision
```

`ml/inference/detector.py` is the single prediction interface used by
*both* the Streamlit dashboard and the FastAPI backend — there is no
duplicated model-calling code anywhere else in the repo.

## Detection pipeline, in detail

1. **Preprocessing** (`ml/preprocessing/preprocess.py`): strips whitespace
   from CICIDS's inconsistently-spaced column names, normalizes mangled
   label strings (the source CSVs contain a mojibake em-dash in some Web
   Attack labels), drops exact duplicate rows, and drops rows with
   inf/NaN feature values (caused by divide-by-zero in rate columns like
   `Flow Bytes/s` when `Flow Duration` is 0).
2. **IsolationForest**, trained only on BENIGN training rows, learns what
   "normal" traffic looks like and flags anomalies.
3. **RandomForestClassifier**, trained only on attack rows (all 14 attack
   types present in this dataset), classifies the specific attack type —
   but only runs when IsolationForest has already flagged something.
4. The Label column is **never** part of the feature vector at any stage.

## How to install

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # adjust MODEL_PATH etc. if needed
```

## How to get the dataset

This project uses the CICIDS2017 "MachineLearningCSV" export (8 day-files,
~850MB, ~2.5M rows after cleaning). It is not committed to this repo. Get it
from Kaggle ("Network Intrusion Dataset", CIC-IDS-2017) or the original
UNB CIC source, and place the 8 CSVs in `data/`.

## How to run ML training + evaluation

```bash
python -m ml.training.train --data-dir data --output-dir ml/models --results-dir results
```

This trains both models from scratch, saves the artifact to
`ml/models/network_ids_model.pkl`, and writes real (not hard-coded)
evaluation output to `results/`:

- `results/metrics.json` — full numeric breakdown (see below)
- `results/classification_report.txt` — sklearn classification reports
- `results/confusion_matrix.png` — end-to-end confusion matrix

On a fresh laptop this takes roughly 2–3 minutes on the full dataset. Pass
`--sample-frac 0.05` to train on a 5% subsample for a fast local sanity
check (not for real evaluation numbers).

### Actual measured results (last run, full dataset)

Test set: 499,596 held-out rows (414,451 benign / 85,145 attack), never
seen during training.

| Stage | Metric | Value |
|---|---|---|
| IsolationForest (binary: benign vs. attack) | Precision | 0.564 |
| IsolationForest (binary: benign vs. attack) | Recall | 0.503 |
| IsolationForest (binary: benign vs. attack) | F1 | 0.532 |
| RandomForest, on rows that ARE attacks (14-class) | Accuracy | 0.998 |
| RandomForest, on rows that ARE attacks (14-class) | Macro F1 | 0.912 |
| End-to-end pipeline (IsolationForest -> RandomForest, all 15 classes) | Accuracy | 0.849 |
| End-to-end pipeline | Macro F1 | 0.230 |
| End-to-end pipeline | Weighted F1 | 0.846 |

**Read this honestly, not optimistically:** the attack *classifier* is
excellent (99.8% accuracy, 0.91 macro-F1) once something is correctly
flagged as anomalous. The bottleneck is the IsolationForest *gate* — its
binary detection F1 is only 0.53, and several minority attack classes
(PortScan, FTP-Patator, SSH-Patator, Bot) are recalled poorly end-to-end
because IsolationForest doesn't flag them as anomalous often enough in the
first place, so RandomForest never gets a chance to classify them. This is a
known, explainable characteristic of unsupervised anomaly detection on
CICIDS2017 (several attack types, especially slow/stealthy scans, have flow
statistics close to benign traffic) — not a bug, and not something the
project claims to have solved. See "Recommended next phases."

## How to start the API

```bash
uvicorn backend.main:app --reload --port 8000
```

## API examples

```bash
curl http://localhost:8000/health
# {"status":"ok","model_loaded":true}

curl http://localhost:8000/api/v1/model/info

curl -X POST http://localhost:8000/api/v1/detect \
  -H "Content-Type: application/json" \
  -d '{"flow": {"Destination Port": 80, "Flow Duration": 1000, "...": "..."}}'
# {"is_anomaly":false,"attack_type":"BENIGN","severity":"None","confidence":null,"anomaly_score":0.13}

curl -X POST http://localhost:8000/api/v1/detect/batch \
  -H "Content-Type: application/json" \
  -d '{"flows": [{"...":"..."}, {"...":"..."}]}'
```

Unknown/missing feature keys are handled gracefully (filled with 0, logged
as a warning) rather than erroring — see `Detector.preprocess`.

## Running with Docker

```bash
python -m ml.training.train   # produces ml/models/network_ids_model.pkl first
docker compose up --build
curl http://localhost:8000/health
```

The compose file runs the **backend only**. Streamlit and Ollama are not
containerized in this phase — Ollama in particular is kept as an external
local dependency (see `.env.example`'s `OLLAMA_HOST`), since containerizing
a local LLM runtime is out of scope for this iteration.

**Disclosure:** the Dockerfile/compose file were written and manually
reviewed, but could not be build-tested in this environment — no Docker
daemon is available in this sandbox (`dockerd` requires privileges this
container doesn't have). Please build-test on your own machine before
relying on it; if `docker compose up` doesn't work first try, the most
likely culprit is a COPY path mismatch, which is easy to fix.

## Tests

```bash
pytest tests/ -v
```

22 tests, all passing: preprocessing (whitespace stripping, inf/NaN
handling, label normalization, dedup), the `Detector` interface (model
loading, single/batch prediction, missing-column handling) using a small
synthetic model so tests run in seconds, and the FastAPI endpoints (health,
detect, batch detect, model info, invalid input, model-not-loaded).

## Known limitations

- IsolationForest's binary detection recall (~0.50) is the main weak point;
  see the results table above for the honest breakdown.
- This CICIDS2017 export doesn't include Source/Destination IP or Timestamp
  columns, so the dashboard's "top attacking IPs" panel will show "Unknown"
  — that's a dataset limitation carried over from the original prototype,
  not something this iteration could fix without different source data.
- No authentication, RBAC, incident correlation, or MITRE ATT&CK mapping —
  explicitly out of scope for this phase (see below).
- Docker setup is unverified in this environment (see disclosure above).
- The AI SOC assistant depends on a local Ollama instance; if unreachable,
  `ask_ollama` returns an explicit `[LLM unavailable: ...]` string instead
  of failing the whole request.

## Recommended next phases

1. **Close the IsolationForest recall gap.** Try: tuning `contamination`
   against a validation set instead of `"auto"`, a supervised binary
   pre-filter as an ensemble alternative, or per-attack-type anomaly
   thresholds — PortScan/Patator-style attacks are the specific classes
   losing the most recall right now (see `results/metrics.json`).
2. **Incident correlation + a real SOC-style frontend**, replacing the
   Streamlit prototype, once the detection numbers above are worth
   presenting live.

Anything beyond that (MITRE mapping, auth, live packet capture, public
deployment) was explicitly deferred per the original project brief and
should only be tackled after phase 1 above.
