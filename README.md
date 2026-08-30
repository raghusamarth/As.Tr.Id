# As.Tr.Id — Autonomous Network Threat Detection

[![CI](https://github.com/raghusamarth/As.Tr.Id/actions/workflows/ci.yml/badge.svg)](https://github.com/raghusamarth/As.Tr.Id/actions/workflows/ci.yml)

A two-stage network intrusion detection pipeline (IsolationForest anomaly gate
-> RandomForest attack classifier) trained on CICIDS2017, served through a
single FastAPI app that exposes both the detection API and a static SOC-style
dashboard, with an optional local LLM (Ollama) as an analyst-assistance layer.

This README reflects the actual current state of the repository after a
Phase 1 (ML cleanup + retraining), Phase 2 (backend), and Phase 3 (dashboard,
CI, containerization) rebuild. It does not describe planned features as if
they exist — see **Known limitations** and **Recommended next phases** at the
bottom for what's deliberately not built yet.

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
                    CICIDS CSV / single flow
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
                           |
                           v
                  backend/ (FastAPI)
              /health  /api/v1/detect
              /api/v1/scan  /api/v1/model/*
                           |
              ┌────────────┴────────────┐
              v                          v
      frontend/ (static SPA,      AI SOC Assistant
      served at "/" by the        (Ollama, local) -
      same FastAPI app)           explains/summarizes
                                   only, never makes
                                   the detection decision
```

`ml/inference/detector.py` is the single prediction interface used by the
FastAPI backend and every test — there is no duplicated model-calling code
anywhere else in the repo. The frontend never talks to the model directly;
it only calls the API, same as any external client would.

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
project claims to have solved. See "Recommended next phases." These are the
same numbers `/api/v1/model/metrics` (and the dashboard's stat cards) serve
at runtime, read straight from `results/metrics.json` — nothing is
hard-coded into the UI.

## How to run it

```bash
uvicorn backend.main:app --reload --port 8000
```

Then open `http://localhost:8000/` — that's the dashboard (`frontend/`),
served by the same FastAPI process as the API. There's no separate frontend
server or build step; `frontend/` is plain HTML/CSS/JS with zero external
dependencies, mounted via `StaticFiles` in `backend/main.py`.

## The dashboard

Light theme by default (toggle in the top-right remembers your choice via
`localStorage`, no build step or extra dependency involved). Four panels,
all backed by the real API - nothing in the dashboard talks to the model
directly:

- **Stat cards** — model status, feature count, attack-class count, and the
  real evaluation numbers above, fetched from `/health`, `/api/v1/model/info`,
  and `/api/v1/model/metrics` on page load.
- **Single flow test** — paste or edit a flow's feature values and send it to
  `/api/v1/detect`. Seeded with two real rows pulled from the CICIDS2017
  dataset (one BENIGN, one DDoS the model correctly flags), not synthetic data.
- **CSV scan** — upload a CICIDS-format CSV (or a subset of one) and it's
  batch-detected server-side via `/api/v1/scan`, then replayed in the browser
  as a live event feed with running counters, attack/severity breakdowns, and
  a **Flagged incidents** panel surfacing the highest-severity individual
  detections (highest severity, then confidence, top 8) separately from the
  full feed. This is a presentation choice, not a claim of live network
  capture: the detection itself already happened in one batched API call
  before the animation starts (see "Known limitations").
- **AI incident report** — after a scan, optionally asks a local Ollama
  model to write a structured incident report via `/api/v1/soc-summary`:
  executive summary (with an auto-detected risk badge), key findings that
  reference the actual flagged incidents above by attack type and severity
  (not just the aggregate counts), recommended actions, and suggested IDS
  tuning. Purely explanatory and never given raw flow features - if Ollama
  isn't running, the panel says so plainly instead of failing or inventing
  a report.

## API examples

```bash
curl http://localhost:8000/health
# {"status":"ok","model_loaded":true}

curl http://localhost:8000/api/v1/model/info
curl http://localhost:8000/api/v1/model/metrics

curl -X POST http://localhost:8000/api/v1/detect \
  -H "Content-Type: application/json" \
  -d '{"flow": {"Destination Port": 80, "Flow Duration": 1000, "...": "..."}}'
# {"is_anomaly":false,"attack_type":"BENIGN","severity":"None","confidence":null,"anomaly_score":0.13}

curl -X POST http://localhost:8000/api/v1/detect/batch \
  -H "Content-Type: application/json" \
  -d '{"flows": [{"...":"..."}, {"...":"..."}]}'

curl -X POST http://localhost:8000/api/v1/scan?max_rows=500 \
  -F "file=@data/Monday-WorkingHours.pcap_ISCX.csv"
# {"rows":[...], "summary":{"total_events":500,"anomaly_count":..., ...}, "truncated":false}
```

Unknown/missing feature keys are handled gracefully (filled with 0, logged
as a warning) rather than erroring — see `Detector.preprocess`. `/api/v1/scan`
is capped at 5000 rows per request server-side (`MAX_SCAN_ROWS` in
`backend/service.py`) regardless of what a caller asks for, so a large upload
can't turn into a multi-minute request. Detection itself is batched into a
small, fixed number of model calls per request rather than one call per row —
looping `predict()` per row is noticeably slower once you're calling it
hundreds of times (see `Detector.predict_batch_transformed`).

## Continuous integration

`.github/workflows/ci.yml` has two jobs, both running on every push and PR
to `main`:

1. **test** - the full pytest suite on Python 3.10 and 3.11, using the
   synthetic in-memory model (see "Tests") - no dataset or trained artifact
   needed.
2. **docker-build** - builds the backend image (`docker build -f
   backend/Dockerfile .`) to catch COPY-path or dependency breakage.

**Disclosure:** neither sandbox this project was developed in (the cloud
build environment, or the local device workspace used for native retraining)
has a usable Docker daemon, so the image has been built and reviewed
carefully but not run end-to-end locally. The CI `docker-build` job above is
the actual first real build verification, on GitHub's runners - check the
badge at the top of this file, or build it yourself with `docker compose up
--build` on a machine with Docker installed, before relying on it.

## Running with Docker

```bash
python -m ml.training.train   # produces ml/models/network_ids_model.pkl first
docker compose up --build
curl http://localhost:8000/health
open http://localhost:8000/   # the dashboard
```

The container runs the backend **and** serves the dashboard (`frontend/` is
copied into the image and mounted by `backend/main.py`). Ollama is not
containerized — it's kept as an external local dependency (see
`.env.example`'s `OLLAMA_HOST`), since containerizing a local LLM runtime is
out of scope for this iteration. The image reads `$PORT` at runtime (falling
back to 8000) for compatibility with PaaS hosts that assign the port
dynamically, and ships a `HEALTHCHECK` hitting `/health`.

## Tests

```bash
pytest tests/ -v
```

34 tests, all passing: preprocessing (whitespace stripping, inf/NaN
handling, label normalization, dedup), the `Detector` interface (model
loading, single/batch prediction, missing-column handling, batched
multi-row inference) using a small synthetic model so tests run in seconds,
the AI incident-report prompt builder (summary formatting, incident
references, required section structure - pure functions, no LLM needed),
and the FastAPI endpoints (health, detect, batch detect, scan, model info,
model metrics, SOC summary incl. flagged incidents, invalid input,
model-not-loaded).

## UI history

The original prototype and the Phase 2 rebuild both used a Streamlit
dashboard (`streamlit_app.py`). Phase 3 replaced it with the static
`frontend/` SPA described above, served directly by FastAPI: one process
instead of two, no Streamlit-specific state-management workarounds, and a
UI that talks to the exact same API any other client would. The two-stage
detection logic (`ml/inference/detector.py`) didn't change — only how
results are displayed did.

## Known limitations

- IsolationForest's binary detection recall (~0.50) is the main weak point;
  see the results table above for the honest breakdown.
- This CICIDS2017 export doesn't include Source/Destination IP or Timestamp
  columns, so the dashboard has no "top attacking IPs" view — that's a
  dataset limitation, not something this iteration could fix without
  different source data.
- The dashboard's CSV scan is a batch computation replayed as an animation,
  not a live network capture — see "The dashboard" above. There is no live
  traffic ingestion in this project.
- No authentication, RBAC, incident correlation, or MITRE ATT&CK mapping —
  explicitly out of scope for this phase (see below).
- The AI SOC assistant depends on a local Ollama instance; if unreachable,
  `ask_ollama` returns an explicit `[LLM unavailable: ...]` string instead
  of failing the whole request.
- Docker build verification happens in CI (see "Continuous integration"),
  not locally - neither development sandbox for this project had a usable
  Docker daemon.

## Recommended next phases

1. **Close the IsolationForest recall gap.** Try: tuning `contamination`
   against a validation set instead of `"auto"`, a supervised binary
   pre-filter as an ensemble alternative, or per-attack-type anomaly
   thresholds — PortScan/Patator-style attacks are the specific classes
   losing the most recall right now (see `results/metrics.json`).
2. **Persist scan/detection history** to the database already configured in
   `config.DATABASE_URL` but not yet used, so past scans survive a restart
   instead of living only in the browser tab that ran them.
3. **MITRE ATT&CK technique mapping** for the 14 attack classes, surfaced in
   `/api/v1/detect` responses — a static lookup table, not a new model.

Anything beyond that (auth, live packet capture) was explicitly deferred per
the original project brief and should only be tackled after the above.
