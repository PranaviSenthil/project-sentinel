# PROJECT SENTINEL — Core Multi-Agent Intelligence Engine (Phase 2)

PROJECT SENTINEL is a universal, domain-agnostic, evidence-grounded autonomous cloud operations and self-healing intelligence engine built for **TRIVORA 2026**, powered by **Adaption Labs**.

> **Phase 2 Scope Note:** All telemetry fixtures in `sentinel/scenarios/` are explicitly marked `simulated=True` and do not represent live AWS or production infrastructure. No infrastructure recovery commands are executed in Phase 2 (`execution_performed=False` is enforced deterministically).

## Architecture

```
NormalizedTelemetry (+ KnowledgeGraph context)
   │
   ▼
Agent 1: DetectorAgent        ──► Healthy? ──► Early Termination (SKIP downstream agents)
   │ (incident detected)
   ▼
Deterministic SeverityPolicy
   │
   ▼
Agent 2: HypothesisAgent      ──► Ranked hypotheses (uncalibrated model confidence estimates)
   │
   ▼
Agent 3: ValidatorAgent       ──► Deterministic evidence-ID verification + Adaption critical audit
   │                              (CONFIRMED | PROBABLE | INSUFFICIENT_EVIDENCE | REJECTED)
   ▼
Agent 4: PlannerAgent         ──► Standardized ActionId proposals (diagnostic_only if unconfirmed)
   │
   ▼
Deterministic RiskPolicyEngine ─► ELIGIBLE_FOR_AUTO_EXECUTION | HUMAN_APPROVAL_REQUIRED | BLOCKED | DIAGNOSTIC_ONLY
   │
   ▼
IncidentAnalysisResult + Audit Trail + Dashboard Timeline (InMemoryIncidentRepository)
```

## Project Structure

- `sentinel/config.py` — Environment-based configuration and thresholds
- `sentinel/logging_utils.py` — Structured logging with secret redaction
- `sentinel/schemas/` — Universal telemetry contract, taxonomy enums, strict agent schemas, incident/API contracts
- `sentinel/providers/` — Live `AdaptionProvider` (`AsyncAdaption`), offline `MockIntelligenceProvider`, and Phase 3+ Adaption Labs interfaces
- `sentinel/agents/` — `DetectorAgent`, `HypothesisAgent`, `ValidatorAgent`, `PlannerAgent`
- `sentinel/graph/` — Lightweight dependency `KnowledgeGraph` (`RUNS_ON`, `DEPENDS_ON`, `CONNECTS_TO`, `CONSUMES_FROM`, `PRODUCES_TO`)
- `sentinel/policy/` — Deterministic `assess_incident_severity` and `RiskPolicyEngine`
- `sentinel/orchestration/` — Fail-closed `IncidentOrchestrator`
- `sentinel/repositories/` — Replaceable `IncidentRepository` interface and `InMemoryIncidentRepository`
- `sentinel/scenarios/` — 14 simulated cross-domain scenarios (11 failures + healthy + insufficient evidence + contradictory evidence)
- `sentinel/api/` — FastAPI app and REST endpoints
- `scripts/run_live_eval.py` — Live Adaption evaluation runner across all scenarios
- `tests/` — Offline unit, policy, orchestrator, scenario, and API test suite

## Setup & Startup (Windows PowerShell)

### 1. Activate Virtual Environment

```powershell
.\.venv\Scripts\Activate.ps1
```

### 2. Configure Credentials Securely (for Live Adaption Mode)

Set `ADAPTION_API_KEY` in your local PowerShell session (never commit keys or put real keys in `.env.example`):

```powershell
$env:ADAPTION_API_KEY = "<your-adaption-api-key>"
$env:SENTINEL_INFERENCE_MODE = "live"
```

### 3. Run the FastAPI Server

```powershell
.\.venv\Scripts\python.exe -m uvicorn sentinel.api.app:app --host 127.0.0.1 --port 8000 --reload
```

Open Swagger UI at `http://127.0.0.1:8000/docs`.

### 4. Run Automated Offline Tests

```powershell
.\.venv\Scripts\python.exe -m pytest
```

### 5. Run Live Adaption Multi-Agent Evaluation (Authenticated Terminal)

```powershell
.\.venv\Scripts\python.exe scripts/run_live_eval.py
```

## REST API Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/health` | Service liveness and config status (redacts secrets) |
| `GET` | `/api/v1/capabilities` | Incident taxonomy, standardized actions, scenarios, Adaption Labs roadmap |
| `POST` | `/api/v1/incidents/analyze` | Analyze normalized telemetry (`mock` or `live` mode) |
| `GET` | `/api/v1/incidents` | List stored incident analyses |
| `GET` | `/api/v1/incidents/{incident_id}` | Retrieve full incident analysis result |
| `GET` | `/api/v1/incidents/{incident_id}/timeline` | Retrieve chronological timeline and per-agent audit trail |
| `POST` | `/api/v1/demo/{scenario_id}` | Execute pipeline on one of the 14 simulated scenarios |
