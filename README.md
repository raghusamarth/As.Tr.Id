# As.Tr.Id — Autonomous Network Threat Detection & SOC Analysis

[![CI](https://github.com/raghusamarth/As.Tr.Id/actions/workflows/ci.yml/badge.svg)](https://github.com/raghusamarth/As.Tr.Id/actions/workflows/ci.yml)

A two-stage network intrusion detection pipeline (IsolationForest anomaly
gate → RandomForest attack classifier) trained on real CICIDS2017 traffic,
served through a single FastAPI app that exposes the detection API, persisted
scan/alert/incident history, and a SOC-style dashboard — with an optional
local LLM (Ollama) as an analyst-assistance layer that is explicitly
downstream of every detection decision, never upstream of it.

This README describes the system as it actually is, not as it's planned to
be. Every number below is read from a committed `results/` file, produced by
running `ml.training.train` against the real dataset — nothing here is
hand-typed. **Known limitations** and **Future work** at the bottom say
plainly what is *not* built, including a few things a real SOC tool would
have (source-IP tracking, live capture) that this dataset and this iteration
genuinely don't support — see "Why no source-IP correlation" below for why
that's a dataset property, not an oversight.

## Getting started

Everything below assumes Python 3.10+ (3.10 and 3.11 are what CI actually
runs against) and a clone of this repo as the working directory.

### 1. Install dependencies

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
# or, to also get ruff (the linter CI runs):
pip install -r requirements-dev.txt
```

### 2. Get a trained model

`ml/models/*.pkl` is gitignored on purpose — it's a build artifact, not
source (see **Security engineering**) — so you either train it yourself or
run the app without one (the API still starts; `/health` just reports
`model_loaded: false` and detection endpoints 503 until a model exists).

To train for real: put the CICIDS2017 CSVs (the CICFlowMeter
`MachineLearningCVE` export — 8 day-files, ~850MB total, not included in
this repo) in `data/`, then:

```bash
python -m ml.training.train --data-dir data --output-dir ml/models --results-dir results
```

Roughly 3–4 minutes on the full ~2.8M-row dataset; produces
`ml/models/network_ids_model.pkl` plus everything under `results/`
(`metrics.json`, `confusion_matrix.png`, `threshold_analysis.csv`,
`per_class_metrics.csv`, `error_analysis.json`). Pass `--sample-frac 0.05`
for a fast local smoke test — not for numbers you'd report anywhere (see
**Evaluation**).

### 3. Start the app

```bash
uvicorn backend.main:app --reload --port 8000
```

Then open `http://localhost:8000/` — the dashboard, served by the same
FastAPI app as the API (`/docs` has interactive Swagger). See **Running with
Docker** below for the containerized equivalent.

### 4. (Optional) enable real AI-generated narratives

Every feature works with **zero LLM configured** — `/health`'s
`ai_assistant_available` and the agent's `llm_available` just report
`false`, `/api/v1/soc-summary` and `/api/v1/agent/investigate` still return
real, evidence-backed responses (see **AI SOC Investigation Agent**), only
the generated narrative is replaced with an honest fallback. To get real
narratives instead:

```bash
ollama serve
ollama pull llama3.2   # or whatever OLLAMA_MODEL is set to
```

`OLLAMA_HOST`/`OLLAMA_MODEL` in `.env.example` already point at the local
default — no other config needed. See **Provider abstraction** for how a
non-Ollama backend would be added.

### 5. Run the tests / linter

```bash
pytest tests/ -v   # 85 tests - none need the real dataset or a trained model
ruff check .        # same rule set CI runs (see pyproject.toml)
```

## Problem

Network intrusion detection sits at an awkward point for machine learning:
attacks are rare, attack *types* are wildly imbalanced (CICIDS2017's test
split has 25,603 DDoS rows and 2 Heartbleed rows), and a fully-supervised
classifier trained on the full class list will happily overfit to whatever
happened to be captured, rather than learning "abnormal" in a way that
generalizes. The original prototype this project replaced also had a more
basic problem: the ground-truth `Label` column was being one-hot-encoded and
fed back into the model as an *input feature* — the model was trained partly
on the answer, which inflates every metric it reports and would fail
completely on live traffic (where there is no label to leak).

## Approach

Two stages, matching how a real SOC alerts on this kind of telemetry:

1. **An unsupervised anomaly gate** (IsolationForest), trained only on
   *benign* traffic. It never sees an attack during training, so it can't
   overfit to CICIDS2017's specific attack mix — it only learns "what normal
   flows on this network look like," which is closer to how you'd actually
   deploy an IDS against traffic whose attack composition you don't know in
   advance.
2. **A supervised attack classifier** (RandomForest), trained only on
   *attack* rows, that names the attack type — but only ever runs on flows
   the gate already flagged. This mirrors a real alerting pipeline: cheap
   coarse filter first, expensive fine-grained classification only on what
   the filter surfaces.

`Label` is never part of the feature vector at any stage — see "Preventing
data leakage" below for how this is enforced and tested, not just asserted.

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
      ┌────────────────────────────────────┐
      │  IsolationForest (benign-only)      │  <- anomaly gate,
      │  decision_function(X) < threshold   │     tuned threshold
      │           |  anomaly?               │     (see Evaluation)
      │           v                         │
      │  RandomForestClassifier             │  <- attack-type classifier,
      │  (attack-only training data)        │     only runs on flagged rows
      └────────────────────────────────────┘
                         |
        DetectionResult {is_anomaly, attack_type,
        confidence, anomaly_score, top_features}
                         |
                         v
                backend/ (FastAPI)
      /api/v1/detect  /api/v1/scan  /api/v1/model/*
                         |
                         v
              backend/persistence.py
        Scan → Detection → Alert → Incident
        (SQLite/SQLAlchemy — see Incident correlation)
                         |
                         v
              Incidents / MITRE mapping
        backend/correlation.py, backend/mitre.py
        (deterministic grouping + curated lookup,
         both read by the agent below AND the API)
                         |
                         v
              AI SOC Investigation Agent
                  backend/agent.py
      bounded tool-selection loop, evidence-first,
        read-only — never writes a detection result
                         |
                         v
        Read-only investigation tools (backend/agent_tools.py)
   get_incident · get_incident_events · get_detection · get_scan
   get_recent_alerts · search_incidents · get_model_metrics
   get_error_analysis · get_mitre_mapping
   (closed whitelist — the LLM never sees SQL or a table name)
                         |
                         v
                  Analyst response
     POST /api/v1/agent/investigate → Evidence / Assessment /
     MITRE ATT&CK / Recommended actions, plus tools_used and
     incident_ids — see "AI SOC Investigation Agent" below
                         |
          ┌──────────────┴──────────────┐
          v                              v
  frontend/ (static SPA,          backend/llm_provider.py
  served at "/" by the           (Ollama, local, via a
  same FastAPI app) —            provider interface —
  includes the AI SOC            see below) - explains an
  Analyst panel                  already-decided incident,
                                  never makes the decision
```

**AI assists investigation but does not determine whether traffic is
malicious.** Every box below "Incidents / MITRE mapping" in this diagram is
read-only with respect to everything above it: the agent can retrieve and
explain what the ML pipeline and the correlation/MITRE logic already
decided, but nothing in `backend/agent.py` or `backend/agent_tools.py` can
change a detection result, an attack classification, a severity, or any
database row.

`ml/inference/detector.py` is the single prediction interface used by the
FastAPI backend and every test — there is no duplicated model-calling code
anywhere else in the repo. The frontend never talks to the model directly;
it only calls the API, same as any external client would.

## Detection pipeline, in detail

1. **Preprocessing** (`ml/preprocessing/preprocess.py`): strips whitespace
   from CICIDS's inconsistently-spaced column names, normalizes mangled
   label strings (the source CSVs contain a mojibake em-dash in some Web
   Attack labels), drops exact duplicate rows, and drops rows with inf/NaN
   feature values (caused by divide-by-zero in rate columns like
   `Flow Bytes/s` when `Flow Duration` is 0).
2. **IsolationForest**, trained only on BENIGN training rows, learns what
   "normal" traffic looks like. The anomaly decision is
   `decision_function(X) < iso_threshold`, where `iso_threshold` is chosen by
   a validation sweep, not sklearn's `contamination="auto"` default — see
   **Evaluation → Threshold tuning**.
3. **RandomForestClassifier**, trained only on attack rows (all 14 attack
   types present in this dataset), classifies the specific attack type — but
   only runs when IsolationForest has already flagged something.
4. **Per-event explainability**: for every anomalous flow, the top 3 feature
   columns by `|z-score|` are attached to the result — see **Detection
   explainability** below.
5. The Label column is **never** part of the feature vector at any stage.

## Preventing data leakage

This was a real bug in the original prototype, so it's treated as a
correctness issue with its own guardrails, not just fixed once:

- `ml/preprocessing/get_feature_columns()` is the single source of truth for
  "what is a feature" — it returns every column *except* `Label`, and both
  training and inference call it, so there is no second code path where
  someone could accidentally re-add the label.
- `tests/test_preprocessing.py::test_get_feature_columns_excludes_label`
  pins this in CI.
- The `StandardScaler` is fit once, on training features only, and reused
  (not refit) at evaluation and inference time.
- The IsolationForest never sees an attack row during `.fit()` — it's fit on
  `X_train[is_benign]`, not the full training set.
- The IsolationForest's decision *threshold* is tuned on a validation split
  carved out of training data — **never** on the final held-out test set
  (see below). Tuning a threshold against your test metric and then
  reporting that metric is its own, subtler form of leakage.

## Evaluation

```bash
python -m ml.training.train --data-dir data --output-dir ml/models --results-dir results
```

Trains both models, saves the artifact to `ml/models/network_ids_model.pkl`,
and writes real (not hard-coded) evaluation output to `results/`:
`metrics.json`, `classification_report.txt`, `confusion_matrix.png`,
`threshold_analysis.csv`, `per_class_metrics.csv`, `error_analysis.json`.
On the full ~2.8M-row dataset this takes roughly 3–4 minutes. Pass
`--sample-frac 0.05` for a fast local sanity check (not for real numbers).

Test set: **499,596 held-out rows** (414,451 benign / 85,145 attack), split
before any fitting happens and never touched again until final scoring.

### Threshold tuning (not just `contamination="auto"`)

`train.py` further splits the training data into a fit set and a 15%
validation set (stratified, disjoint from the test set). A scout
IsolationForest is fit on the fit-set's benign rows, then
`ml.evaluation.evaluate.sweep_iso_threshold` sweeps `decision_function()`
cutoffs against the validation set and picks the threshold maximizing F1
there — the full precision/recall/F1 curve for every threshold tried is in
`results/threshold_analysis.csv`, not just the winning point. The **final**
model is then refit on all training-benign rows using that threshold; the
test set is scored exactly once, after the threshold is already fixed.

| | Precision | Recall | F1 |
|---|---|---|---|
| sklearn `contamination="auto"` (baseline) | 0.564 | 0.503 | 0.532 |
| **Tuned threshold (this project)** | **0.576** | **0.562** | **0.569** |

A real, modest, honestly-measured improvement — recall up 5.9 points, F1 up
3.7 points, on the exact same fitted forest and the exact same test set. Not
a miracle fix (see "Known limitations" — the gate is still the bottleneck),
but a defensible one, and both numbers are served live from
`/api/v1/model/metrics` so the comparison isn't just a README claim.

### Full results table

| Stage | Metric | Value |
|---|---|---|
| IsolationForest gate (tuned threshold) | Precision / Recall / F1 | 0.576 / 0.562 / 0.569 |
| RandomForest, on rows that ARE attacks (14-class) | Accuracy / Macro F1 | 0.998 / 0.912 |
| End-to-end pipeline (gate → classifier, 15 classes) | Accuracy | 0.855 |
| End-to-end pipeline | Macro F1 / Weighted F1 | 0.242 / 0.856 |

**Read this honestly, not optimistically:** the attack *classifier* is
excellent (99.8% accuracy, 0.91 macro-F1) once something is correctly
flagged as anomalous. The bottleneck is still the IsolationForest *gate* —
tuning its threshold helped, but several attack classes are still recalled
poorly end-to-end because the gate doesn't flag them often enough for the
classifier to ever see them. See **Error analysis** for exactly which ones
and by how much — this is not a vague caveat, it's a measured breakdown.

## Error analysis

`results/error_analysis.json` and `results/per_class_metrics.csv` exist
specifically so "84.9% accuracy" (now 85.5%) is never the whole story. Also
served live via `GET /api/v1/model/error-analysis`, and rendered as the
dashboard's **Model observatory** panel.

**Worst end-to-end recall (attack classes):**

| Class | Recall | Support |
|---|---|---|
| FTP-Patator | 0.0% | 1,186 |
| SSH-Patator | 0.0% | 644 |
| Web Attack - Sql Injection | 0.0% | 4 |
| PortScan | 0.3% | 18,139 |
| Web Attack - XSS | 0.8% | 130 |

PortScan is the most consequential of these — 18,139 test rows, essentially
none of them recalled end-to-end, because slow/methodical port scans produce
flow statistics close enough to benign traffic that the anomaly gate rarely
fires on them. The classifier itself is not the problem: on true-attack-only
evaluation it does fine on PortScan (99.8% RF accuracy overall). The gate
never hands it the row.

**Most confused label pairs** (true → predicted, from the end-to-end
pipeline):

| True | Predicted | Count |
|---|---|---|
| PortScan | BENIGN | 18,089 |
| DDoS | BENIGN | 10,310 |
| BENIGN | Infiltration | 10,189 |
| BENIGN | DoS GoldenEye | 6,228 |
| DoS Hulk | BENIGN | 4,596 |

**Benign false-positive rate: 8.5%** (35,176 of 414,451 benign test rows
incorrectly flagged) — the cost of the recall improvement above: a slightly
looser gate catches more attacks but also flags more benign traffic. Both
numbers are shown together everywhere this project reports them, not
separately where one could be quoted without the other.

## Detection explainability

Every anomalous `DetectionResult` carries `top_features`: the 3 feature
columns with the largest `|z-score|` for that specific row.

This is a genuine per-event explanation, not global feature importance
applied uniformly to every row: `StandardScaler`'s output *is* a z-score
(`(x - benign_train_mean) / benign_train_std`), so the largest-magnitude
values in one scaled row are, by construction, that flow's biggest
deviations from normal training traffic.

What it does **not** explain: which features drove the RandomForest
classifier's attack-*type* call, or feature interactions — only why the
IsolationForest gate flagged the row in the first place. SHAP could cover
the classifier side too; it was deliberately left out — computing SHAP
values for a 300-tree RandomForest on every row of a 5,000-row scan is
materially slower and adds a dependency, for a portfolio-scale project. That
tradeoff is written down in `Detector._explain_row`'s docstring, not just
here.

## Incident model & correlation

The dashboard doesn't just list detections — it distinguishes four things,
each a real table in `backend/db.py`:

```
Flow → Detection (every row's two-stage decision, anomalous or not)
     → Alert      (the anomalous subset — worth a human's attention)
     → Incident   (a deterministic grouping of one scan's alerts)
```

`Alert` is currently a 1:1 mirror of anomalous `Detection`s, kept as its own
table (not a query filter) so a future deterministic rule engine could
create alerts that aren't backed by an ML anomaly at all, without a schema
change.

### Why no source-IP correlation

A real SOC tool correlates alerts by source host and time window. This
project doesn't, on purpose: the CICIDS2017 export this pipeline trains and
scans against (the CICFlowMeter `MachineLearningCVE` files) has **no
Source IP, Destination IP, or per-flow timestamp column** — the CSVs start
at `Destination Port` and end at `Label`. Faking IPs or timestamps to make
the correlation demo look more impressive was explicitly ruled out.

What the dataset *does* have, on every row: `attack_type` (the classifier's
call) and `Destination Port`. `backend/correlation.py` groups one scan's
alerts by `(attack_type, destination_port)` — e.g. twelve PortScan alerts
all aimed at port 445 become one incident, "PortScan activity toward port
445 (12 alerts)". This is plain deterministic grouping, described that way
everywhere it's surfaced in the UI — never as behavioural analytics or host
tracking it isn't.

### Severity

Alert severity comes from a static, documented map in
`backend/service.py::ATTACK_SEVERITY` (attack category → severity).
Incident severity is the **worst alert severity in the group**, escalated
one level if the group has **5 or more alerts** (capped at Critical) — both
factors (severity, alert_count) stay visible on the incident record, so the
escalation is checkable, not a black box. The LLM never determines severity.

### MITRE ATT&CK mapping

`backend/mitre.py` is an 11-entry, hand-written lookup from `attack_type` to
a *potential* ATT&CK technique — not a model output, and not asserted as
ground truth. Every entry carries a one-line `reason`, and the frontend
labels every one of these **"Potential mapping"**, never "MITRE technique."
Attack types without one clean, defensible single-technique correspondence
(Bot, Heartbleed, Infiltration — each could be several different techniques
depending on what actually happened on the wire, which flow-level features
can't distinguish) are left unmapped rather than forced.

## Persistence

`config.DATABASE_URL` existed since early in the project but was never
actually wired up — every scan disappeared on refresh. It's now real:
SQLite by default (`backend/db.py`, SQLAlchemy), a `DATABASE_URL` pointing
at Postgres works without any model changes. Every `/api/v1/scan` call
persists the scan, its per-row detections, the anomalous subset as alerts,
and the correlated incidents — the dashboard's **Recent scans** panel lists
them, and reopening one replays its event feed and incidents without
re-running detection.

## SOC dashboard

Served at `/` by the same FastAPI process — plain HTML/CSS/JS
(`frontend/`), zero external dependencies, no build step. Light/dark theme,
default light, toggled and persisted client-side.

- **System health row** — four real checks (API reachability, model loaded,
  database connectivity via `SELECT 1`, a short-timeout ping to Ollama), not
  hardcoded pills.
- **Stat cards** — model status, feature/class counts, and the live
  evaluation numbers above, including the tuned-vs-baseline threshold delta.
- **Single flow test** — send one flow's feature values to `/api/v1/detect`,
  seeded with two real CICIDS rows (one BENIGN, one DDoS the model correctly
  flags). Shows the `top_features` explanation when the result is anomalous.
- **CSV scan** — upload a CICIDS-format CSV, batch-detected server-side via
  `/api/v1/scan`, then replayed as a live event feed. This is a presentation
  choice, not a claim of live capture: detection already happened in one
  batched request before the animation starts (see "Known limitations").
- **Flagged incidents** — the highest-priority individual detections from
  the current scan, ranked by severity then confidence.
- **Incidents** — the scan's server-correlated incidents, with severity,
  alert count, and MITRE "Potential mapping" badges where one exists.
- **Recent scans** — every persisted scan, reopenable.
- **Model observatory** — the threshold comparison and error-analysis tables
  above, rendered live from the API, not copy-pasted into the page.
- **AI SOC Assistant** — optionally asks a local Ollama model to write a
  structured incident report. Purely explanatory; degrades to an explicit
  `[LLM unavailable: ...]` message, never a failure, if Ollama isn't running.

## AI SOC assistant

`backend/llm.py` builds a prompt (`build_soc_prompt`) from a scan's already-
computed summary and specific flagged incidents (row index, attack type,
severity, confidence, score) and asks a local Ollama model
(`ask_ollama`, hitting `OLLAMA_HOST`) to write a four-section report
(Executive Summary / Key Findings / Recommended Actions / Suggested IDS
Tuning). The architecture is one-directional and enforced by code structure,
not just policy:

```
DETECTION (ML + deterministic rules)
        |
        v
     INCIDENT
        |
        v
     AI SOC  →  explanation only
```

The LLM is never in the call path of `/api/v1/detect` or `/api/v1/scan` —
it only runs afterward, against a `SocSummaryRequest` built from already-
finalized detection output, and its response is rendered as prose, never
parsed back into a severity, confidence, or detection field. If the model
invents something not in the summary it was given, that's a prompt-quality
problem to iterate on, not a detection-integrity problem, because it can't
change what was already decided.

## AI SOC Investigation Agent

`/api/v1/soc-summary` above answers "what happened in this scan"; the agent
answers open-ended follow-up questions - "why", "how confident", "what
should I do about it" - by actually looking things up instead of only
summarizing one pre-computed payload. **AI assists investigation but does
not determine whether traffic is malicious** - every fact it states comes
from a read-only tool call against data the ML pipeline and the correlation/
MITRE logic already produced; nothing here can create, edit, or delete a
row, or change a detection's `is_anomaly`, `attack_type`, or `severity`.

### Tools

`backend/agent_tools.py` exposes nine read-only tools, each a plain function
over the existing SQLAlchemy models / MITRE lookup / `results/*.json` files
- no new query logic, nothing duplicated from `backend/main.py`'s own
endpoints beyond a couple of small JSON-reading helpers (kept local to avoid
a circular import, not because the query logic itself differs):

```
get_incident(incident_id)          get_recent_alerts(limit=10)
get_incident_events(incident_id)   search_incidents(severity?, attack_type?, limit=10)
get_detection(detection_id)        get_model_metrics()
get_scan(scan_id)                  get_error_analysis()
                                    get_mitre_mapping(attack_type)
```

`TOOLS` in that module is a closed whitelist. `run_tool(name, args, db)` is
the *only* way the agent ever calls one: it rejects any name not in the
whitelist, validates argument types before coercing them (no `eval`, no
`getattr` on model-controlled strings), and catches any exception a tool
raises and turns it into `{"error": "..."}` instead of ever propagating into
a 500 - a bad `incident_id` is just another piece of evidence, not a crash.

### Provider abstraction

`backend/llm_provider.py` defines an `LLMProvider` interface
(`complete(prompt, timeout)`, `is_available()`) and one implementation,
`OllamaProvider`, which wraps the *existing* `backend.llm.ask_ollama`
unchanged - `/api/v1/soc-summary` behaves exactly as it did before this
module existed. `backend/agent.py` only ever calls `get_provider()`
(driven by `config.LLM_PROVIDER`, default `"ollama"`) and the interface
above; it never imports `OllamaProvider` or touches Ollama's HTTP API
directly. Adding a second provider later is a new class in
`llm_provider.py` plus a config value - the agent loop doesn't change.

### The investigation loop

```
analyst question (+ optional incident_id)
        |
        v
deterministic evidence seed          <- e.g. incident_id given: always
(backend/agent.py::_seed_evidence)      fetch that incident + its events
        |                                first, regardless of the LLM
        v
 ┌─────────────────────────────┐
 │ agent picks ONE read-only    │  <- via the configured LLMProvider;
 │ tool, or gives a final answer│     bounded by config.AGENT_MAX_TOOL_CALLS
 └─────────────────────────────┘     (default 4) so a stuck/adversarial
        |            ^                model can't loop forever
        v            |
   tool result -------┘
        |
        v (after a final answer, or the call limit is hit)
   structured AgentResult
   evidence / tools_used / incident_ids / mitre / answer
```

Also bounded: `config.AGENT_MAX_CONTEXT_CHARS` (evidence text truncated
before it's put in a prompt), `config.AGENT_MAX_RESPONSE_CHARS` (answer
truncated with an explicit `[truncated]` marker, never silently), and
`config.AGENT_TIMEOUT_SECONDS` per LLM call. If the provider is unreachable,
returns unparseable text twice in a row, or the call limit is reached, the
loop stops and a plain, honest fallback assessment is used instead - the
Evidence section is unaffected either way, since it's built from tool
results, never from the LLM's own text.

### Evidence-first responses

Every answer has four sections, in this order, and only two of them are
LLM-authored:

| Section | Source |
|---|---|
| `## EVIDENCE` | Generated entirely in Python from actual tool results - one line per tool call, e.g. "Retrieved Incident #17: PortScan activity toward port 445 (severity Medium)". Never touched by the LLM. |
| `## ASSESSMENT` | The LLM's interpretation of the evidence above - explicitly labeled as interpretation, never restated as fact. |
| `## MITRE ATT&CK` | Generated from `get_mitre_mapping` / an incident's own MITRE fields, labeled "Potential mapping" - same honesty convention as the rest of the app (see MITRE ATT&CK mapping above). Omitted entirely when nothing matched. |
| `## RECOMMENDED ACTIONS` | The LLM's suggested next steps for a human analyst - never auto-executed. |

The API response (`AgentInvestigateResponse`) carries the same guarantee
structurally: `evidence`, `tools_used`, `incident_ids`, and `mitre` are
built from tool results regardless of what the LLM's prose says, so even if
a small local model gets a number wrong in its `assessment` text, those
fields stay accurate - `tests/test_agent.py::test_evidence_reflects_real_tool_results_not_llm_claims`
pins exactly this by giving a fake provider a deliberately wrong claim and
asserting the structured fields still match the real persisted data.

### Transparency

The frontend's AI SOC Analyst panel shows, per answer: which tools were
consulted (a `✓ tool_name` chip per call - a concise action summary, not a
hidden chain-of-thought), the rendered Evidence/Assessment/MITRE/Recommended
sections, and badges for every incident ID and MITRE technique the answer
touched.

### Safety

The agent is read-only, full stop. No shell execution, no arbitrary SQL, no
file execution, no network scanning, no firewall/remediation actions - see
`backend/agent_tools.py`'s module docstring and
`tests/test_agent.py::test_all_tools_are_read_only` /
`test_investigate_end_to_end_leaves_no_pending_writes`, which assert
`session.new`/`session.dirty`/`session.deleted` stay empty after every tool
call and after a full investigation, not just that it "looks" read-only.

### Pre-built investigations

Eight buttons in the dashboard's AI SOC Analyst panel send canned questions
through this same `POST /api/v1/agent/investigate` endpoint - not separate
hard-coded prompts:

- Investigate highest-risk incident
- Explain this incident
- Summarize recent activity
- Explain why this was detected
- Analyze attack distribution
- Explain model performance
- Map this incident to MITRE
- Recommend next steps

### Example questions

```
What is the highest-risk incident?
Why was Incident #12 considered high severity?
What evidence supports this classification?
What MITRE technique does this incident correspond to?
Summarize the recent attack activity.
Which attack classes are being detected most frequently?
How confident is the model?
Investigate the most suspicious incident.
```

## API

```
GET  /health                        Real API/model/database/AI-assistant checks
GET  /api/v1/model/info             Feature count, attack classes, artifact metadata
GET  /api/v1/model/metrics          Real evaluation numbers (404s if untrained)
GET  /api/v1/model/error-analysis   Per-class recall, confused pairs, benign FPR

POST /api/v1/detect                 One flow -> DetectionResult (+ top_features)
POST /api/v1/detect/batch           Many flows, one batched call

POST /api/v1/scan                   CSV -> detections, persisted (scan_id returned)
GET  /api/v1/scans                  Recent scans
GET  /api/v1/scans/{id}             One scan's full detail (every row)

GET  /api/v1/incidents              Correlated incidents (optional ?scan_id=)
GET  /api/v1/incidents/{id}         One incident + its alerts
GET  /api/v1/alerts                 Raw alerts (optional ?scan_id=)

POST /api/v1/soc-summary            Ollama-generated report (analyst-assistance only)

POST /api/v1/agent/investigate      Read-only AI SOC investigation agent (see below)
```

Interactive docs at `/docs` (FastAPI's default Swagger UI) work as normal.

```bash
curl http://localhost:8000/health
# {"status":"ok","model_loaded":true,"database_connected":true,"ai_assistant_available":false}

curl -X POST http://localhost:8000/api/v1/detect \
  -H "Content-Type: application/json" \
  -d '{"flow": {"Destination Port": 80, "Flow Duration": 1000, "...": "..."}}'
# {"is_anomaly":false,"attack_type":"BENIGN","severity":"None","confidence":null,
#  "anomaly_score":0.13,"top_features":[]}

curl -X POST "http://localhost:8000/api/v1/scan?max_rows=500" \
  -F "file=@data/Monday-WorkingHours.pcap_ISCX.csv"
# {"rows":[...],"summary":{...},"truncated":false,"scan_id":17}

curl http://localhost:8000/api/v1/incidents?scan_id=17

curl -X POST http://localhost:8000/api/v1/agent/investigate \
  -H "Content-Type: application/json" \
  -d '{"message": "Explain this incident", "incident_id": 17}'
# {"answer":"## EVIDENCE\n- Retrieved Incident #17: ...\n\n## ASSESSMENT\n...",
#  "evidence":[...],"tools_used":["get_incident","get_incident_events","get_mitre_mapping"],
#  "incident_ids":[17],"mitre":[{"technique_id":"T1046","tactic":"Discovery",...}],
#  "provider":"ollama","llm_available":false}
```

Unknown/missing feature keys are filled with 0 and logged, not errored — see
`Detector.preprocess`. `/api/v1/scan` is capped at 5,000 rows per request
server-side (`MAX_SCAN_ROWS`) regardless of what a caller asks for, and at
`MAX_UPLOAD_BYTES` (300MB by default, comfortably covering a full CICIDS2017
day-file) before that cap is even reached (see Security).

## Performance

`Detector.predict_batch_transformed` makes exactly two model calls per
request (one `IsolationForest` batch call, one `RandomForest.predict_proba`
restricted to the rows the gate flagged) instead of one pair of calls per
row. Looping the single-row predict path in Python re-pays sklearn's fixed
per-call overhead every time; batching amortizes it once.

| Rows | Per-row loop | Batched | Speedup |
|---|---|---|---|
| 500 | ~16s | ~0.2s | ~80× |

(Measured on the same fitted model, same machine, same 500-row CICIDS
sample — the exact numbers will vary by hardware, the ~80× ratio is the
point being demonstrated, not a portable benchmark claim.)

## Security engineering

Because this is a security-adjacent project, the application itself was
reviewed, not just the model:

- **Upload limits**: `/api/v1/scan` enforces both a byte-size ceiling
  (`config.MAX_UPLOAD_BYTES`, 300MB default, checked before parsing) and a
  row cap (`MAX_SCAN_ROWS`) — the byte check matters because the row cap
  alone can't stop a huge upload from being read into memory first. 300MB
  (not a tighter figure) is sized for the files this project actually
  expects to be uploaded — a real CICIDS2017 day-file is 50-225MB — while
  still firmly rejecting a genuinely oversized/malicious upload.
- **No filesystem writes from uploads**: the CSV is parsed entirely
  in-memory (`pd.read_csv(io.BytesIO(raw))`); the client-supplied filename
  is stored as a plain string in the database for display, never used to
  construct a filesystem path — so path traversal via a crafted filename
  doesn't apply here.
- **No shell/subprocess/eval**: nothing in `backend/` or `ml/` shells out,
  evals, or execs. The only deserialization is `pickle.load` on the trained
  model artifact — `ml/inference/detector.py::load_model` documents this as
  an accepted risk (pickle is unsafe for untrusted input), scoped by the
  fact that `MODEL_PATH` is an operator-set config value, never derived from
  a request; no endpoint lets a client upload or replace it.
- **No secrets in the repo**: `.env` is gitignored; `.env.example` documents
  every variable and holds no real values; `astrid.db` (SQLite) is
  gitignored too.
- **Error responses**: `/api/v1/*` returns the actual exception message on
  4xx (e.g. "Could not parse CSV: ...") to help a developer debug a bad
  request — acceptable for a local/portfolio tool, but a production
  deployment behind a real trust boundary should sanitize these before
  exposing them externally (see Future work).

No dependency-vulnerability scan is wired into CI yet — see Future work.

## Continuous integration

`.github/workflows/ci.yml` runs three jobs on every push/PR to `main`:

- **lint** — `ruff check .` (real-bug rules: undefined names, bugbear
  footguns, import hygiene — not a full style rewrite of an already-
  consistent codebase).
- **test** — the full pytest suite on Python 3.10 and 3.11, using the
  synthetic in-memory model (see Testing) so it doesn't need the 850MB
  dataset or a trained artifact.
- **docker-build** — actually builds `backend/Dockerfile`. This is the real
  first Docker verification for this project: neither the cloud sandbox nor
  the local dev machine used to build it had a usable Docker daemon
  available, so "the image builds cleanly in CI" is stated as exactly that,
  not as "verified running in production."

## Running with Docker

```bash
python -m ml.training.train   # produces ml/models/network_ids_model.pkl first
docker compose up --build
curl http://localhost:8000/health
open http://localhost:8000/   # the dashboard
```

The container runs the backend **and** serves the dashboard (`frontend/` is
copied into the image). Ollama is not containerized — kept as an external
local dependency (`OLLAMA_HOST` in `.env.example`), since containerizing a
local LLM runtime is out of scope for this iteration. The image reads
`$PORT` at runtime (falling back to 8000) for PaaS hosts that assign the
port dynamically, and ships a `HEALTHCHECK` hitting `/health`.

## Testing

```bash
pytest tests/ -v
```

**85 tests**, all passing, none dependent on the 850MB dataset or a trained
artifact being present:

- **Preprocessing** — whitespace stripping, inf/NaN handling, label
  normalization, dedup, leakage-prevention (`get_feature_columns` excludes
  `Label`).
- **Detector** — model loading, single/batch prediction, missing-column
  handling, batched multi-row inference, the tuned-threshold decision rule
  vs. the `.predict()` fallback for older artifacts, and the explainability
  output shape.
- **Threshold sweep** — `sweep_iso_threshold` on a synthetic fitted forest:
  writes the full CSV, picks a defensible threshold, handles a
  zero-attack validation split without dividing by zero.
- **Correlation** — incident grouping by `(attack_type, destination_port)`,
  the severity-escalation rule, MITRE lookup (present and absent cases).
- **Persistence** — `Scan`/`Detection`/`Alert`/`Incident` round-trip against
  a real (throwaway, per-test) SQLite file.
- **API** — health (including the new real sub-checks), detect, batch
  detect, scan (including the upload-size-limit 413 and full
  persist-then-retrieve round trip through `/scans`, `/incidents`,
  `/alerts`), model info/metrics/error-analysis, SOC summary (including
  that the built prompt references specific flagged incidents), invalid
  input, model-not-loaded.
- The AI assistant's tests never require a running Ollama instance — CI
  never depends on an external LLM.
- **AI SOC agent** (`tests/test_agent.py`, 25 tests) — every tool against a
  real seeded incident (including a missing-id lookup that returns
  `{"error": ...}` instead of raising), a scripted fake `LLMProvider` (no
  real Ollama involved) exercising the tool-selection loop, the endpoint,
  an unknown-tool request from the "model", unparseable model output, the
  hard tool-call limit (asserts the exact number of provider calls made,
  so a stuck loop would fail the test), the unavailable-provider fallback,
  that the structured `evidence`/`incident_ids` fields reflect real
  persisted data even when a fake model's prose claims otherwise, that no
  tool output or fallback answer ever contains a fabricated IPv4 address,
  and that `session.new`/`dirty`/`deleted` stay empty after every tool call
  and after a full investigation.

## UI history

The original prototype and an early rebuild pass both used a Streamlit
dashboard. That was replaced with the static `frontend/` SPA described
above, served directly by FastAPI: one process instead of two, no
Streamlit-specific state-management workarounds, and a UI that talks to the
exact same API any other client would. The two-stage detection logic
(`ml/inference/detector.py`) didn't change through that switch — only how
results are displayed did.

## Engineering decisions

- **Why two-stage detection, not one supervised 15-class model?** A
  15-class classifier trained on this exact attack mix would look great on
  this test set and tell you nothing about traffic containing an attack
  type it's never seen. The unsupervised gate only has to learn "normal,"
  which generalizes better to unknown attack shapes — at the cost of the
  recall gap documented above. That tradeoff is the actual subject of this
  project, not something to hide.
- **Why IsolationForest specifically?** Cheap to train and score at this
  row count (millions of rows, tens of features), no distributional
  assumptions, and a `decision_function` that gives a tunable continuous
  score rather than only a binary label — which is what made the threshold
  sweep possible at all.
- **Why does the classifier only run on flagged rows?** It's both a
  performance choice (300-tree RandomForest on ~2.4M rows we already know
  are benign would be wasted work) and the honest architecture: the
  classifier's 99.8% accuracy number only means something in the context of
  "given the gate already thinks this is worth a second look."
- **Why is the AI assistant strictly downstream?** An LLM that could
  influence severity or the anomaly decision would make every metric in
  this README unfalsifiable — you couldn't tell if a good result came from
  the model or from the LLM quietly smoothing it over. Keeping it prose-only
  and post-hoc means the ML numbers stay real numbers.
- **Why batch inference?** Discovered, not requested: building the scan
  feature surfaced that per-row `.predict()` calls dominated request time.
  Fixed once, in `Detector.predict_batch_transformed`, used everywhere.
- **Why FastAPI + a static frontend, not React?** The dashboard's job is to
  show real API responses clearly, not to demonstrate framework breadth.
  Vanilla JS with zero build step keeps "clone, install, run" honest.
- **Why SQLite by default, not Postgres?** Zero-friction local/demo use;
  `DATABASE_URL` swaps to Postgres with no code changes, since
  `backend/db.py` uses SQLAlchemy's ORM, not raw SQLite-specific SQL.
- **Why no live packet capture?** Explicitly descoped for this iteration —
  see Future work. Calling the CSV-scan feature "live" would have been the
  single most misleading claim this README could make; it isn't.

## Known limitations

- The IsolationForest gate's recall (0.562, up from 0.503) is still the
  main weak point — several attack classes, PortScan foremost, are barely
  recalled end-to-end. See **Error analysis** for the honest, specific
  breakdown, not a vague caveat.
- This CICIDS2017 export has no Source IP, Destination IP, or Timestamp
  columns, so incident correlation is by `(attack_type, destination_port)`
  only, and there is no timeline/host-tracking view — a dataset property,
  not something this iteration could fix without different source data (see
  **Why no source-IP correlation**).
- The CSV scan is a batch computation replayed as a client-side animation,
  not live network capture or PCAP analysis — no such ingestion exists yet.
- Per-event explainability covers the anomaly gate (z-score deviation), not
  the classifier's attack-type call — SHAP was deliberately left out (see
  **Detection explainability**).
- No authentication or RBAC — this is a local/demo tool, not a
  multi-tenant product.
- The AI SOC assistant depends on a local Ollama instance; if unreachable,
  `ask_ollama` returns an explicit `[LLM unavailable: ...]` string.
- No dependency-vulnerability scanning in CI yet.
- Docker is verified by a CI build step, not by running the container
  against production traffic.

## Future work

Roughly in the order it would actually get tackled:

1. **PCAP ingestion** — extract flows from an uploaded `.pcap` (via a
   flow-extraction library) instead of requiring a pre-processed CICIDS CSV.
   Would also be the way to eventually get real timestamps/IPs for a
   timeline and true source-based correlation.
2. **A small deterministic rule engine** alongside the ML gate (e.g.
   connection-rate / unique-destination-port heuristics for scan detection)
   — not to replace the model, but because a real IDS is realistically
   ML *and* rules, not one or the other.
3. **A richer AI SOC assistant** — turn the current one-shot report into a
   follow-up Q&A interface ("what should I investigate next?") grounded in
   the same incident context, still strictly downstream of detection.
4. **Replay scenarios** — named, reproducible demo scans (e.g. "PortScan
   scenario," "DDoS scenario") built from small committed samples of the
   real dataset, clearly labeled as demo data.
5. **Dependency/security scanning in CI** (e.g. `pip-audit`) and sanitized
   error responses for a non-local deployment.
6. **An actual deploy target** — currently developed and CI-verified only;
   picking and configuring a real host is intentionally out of scope until
   the above is done.

Explicitly **not** planned: Kubernetes, Kafka, Redis, a microservice split,
Terraform, a service mesh, or OAuth/RBAC — none of them solve a problem this
project actually has yet, and adding them now would be resume-keyword
engineering, not engineering.
