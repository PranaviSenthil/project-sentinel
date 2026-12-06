# PROJECT SENTINEL — Autonomous Cloud Operations & Self-Healing Platform

**Tagline:** *Observe. Understand. Recover. Evolve.*  
**Core Principle:** *Autonomous where safe. Human-controlled where necessary.*

Built for **TRIVORA 2026 (AI × Cloud)** powered by **Adaption Labs**, **Supabase (PostgreSQL + Auth + RLS)**, **FastAPI**, **AWS (Boto3)**, **Docker SDK**, **psutil**, and a **React + TypeScript + Tailwind CSS** light-theme Enterprise Command Center.

---

## Architecture

```text
Connected Applications & Infrastructure (AWS EC2/CloudWatch/ECS/SQS, Docker, HTTP, PostgreSQL, Host psutil, Prometheus)
   │
   ▼
Universal Integration Layer (22 categories, SSRF guard, PII/secret redaction)
   │
   ▼
Continuous Monitoring Engine (Polling, deduplication, cooldowns, freshness tracking)
   │
   ▼
Adaption Multi-Agent Intelligence (Detector → Hypothesis → Validator → Planner)
   │   ├── glm-5.3-flash (Detector & Planner, low reasoning_effort)
   │   └── qwen3.8-27b (Hypothesis & Validator, low reasoning_effort)
   ▼
Cloud Knowledge Graph (Verified, manual, and inferred dependencies)
   │
   ▼
Deterministic Severity & Risk Policy Engine (ELIGIBLE_FOR_AUTO_EXECUTION | HUMAN_APPROVAL_REQUIRED | DIAGNOSTIC_ONLY | BLOCKED)
   │
   ▼
Controlled Recovery Execution & Independent Verification (Dry-Run, Simulated, Gated Live + Consecutive Health Probes)
   │
   ▼
Supabase Persistence, Audit Trail, Adaptive Learning & Light-Theme Command Center UI
```

---

## Local Startup Commands (Windows PowerShell)

### 1. Apply Database Migrations (Supabase PostgreSQL)
Ensure `.env` contains `ADAPTION_API_KEY`, `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, and `DATABASE_URL` (never commit `.env`).
```powershell
.\.venv\Scripts\python.exe -c "from sentinel.database import DatabaseManager, apply_migrations; print(apply_migrations(DatabaseManager()))"
```

### 2. Start Backend API + Monitoring Service
```powershell
.\.venv\Scripts\python.exe -m uvicorn sentinel.api.app:app --host 127.0.0.1 --port 8000 --reload
```
OpenAPI docs: `http://127.0.0.1:8000/docs`

### 3. Start Light-Theme React Frontend
```powershell
cd frontend
npm run dev
```
Open `http://127.0.0.1:5173`. Sign up or sign in using Supabase Auth to access all 14 dashboard pages.

---

## Automated Tests & Live Evaluation

- **Backend Test Suite (58 tests):**
  ```powershell
  .\.venv\Scripts\python.exe -m pytest
  ```
- **Frontend Build & Test:**
  ```powershell
  cd frontend
  npm test
  npm run build
  ```
- **Live 14-Scenario Adaption Evaluation:**
  ```powershell
  .\.venv\Scripts\python.exe scripts/run_live_eval.py --output eval_reports/live_eval_report_optimized.json
  ```

---

## Production & Cloud Deployment

- **Docker Compose:**
  ```powershell
  docker compose up --build -d
  ```
- **AWS Cross-Account Integration:** See [docs/CLIENT_INTEGRATION.md](docs/CLIENT_INTEGRATION.md) and least-privilege IAM templates in `deployment/`.
