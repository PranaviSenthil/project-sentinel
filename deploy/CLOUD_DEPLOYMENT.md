# PROJECT SENTINEL — Cloud Deployment & Live Recovery Activation Guide

## 1. Architecture Overview

PROJECT SENTINEL separates API serving, 24/7 autonomous monitoring, and UI delivery so continuous monitoring and self-healing run independently of any open browser session or operator workstation:

- **`sentinel-backend`** (`uvicorn sentinel.api.app:app`): Handles REST APIs, RBAC authentication, SSE live stream, Trigger Lab, and Human Approval resume actions. When deployed alongside `sentinel-worker`, set `SENTINEL_ENABLE_BACKGROUND_MONITORING=false` on the API container to prevent duplicate scheduler loops.
- **`sentinel-worker`** (`python -m sentinel.worker`): Runs `ContinuousMonitoringService`, `AutonomousIncidentEngine`, durable SQLite telemetry buffering/replay, and startup crash reconciliation continuously in the background.
- **`sentinel-frontend`** (`nginx`): Serves the built Vite React SPA and proxies `/api/` and SSE `/api/v1/stream` cleanly.

## 2. Database Resilience (Direct IPv6 + IPv4 Session Pooler + Durable Buffer)

- `DatabaseManager` automatically tries direct `DATABASE_URL` first and fails over seamlessly to Supabase's **IPv4 Session Pooler** (`DATABASE_POOLER_URL` or `aws-1-<region>.pooler.supabase.com:5432`) if IPv6 networks time out.
- Optional explicit env override:
  ```env
  DATABASE_POOLER_URL=postgresql://postgres.<project-ref>:<url-encoded-password>@aws-1-ap-northeast-1.pooler.supabase.com:5432/postgres?sslmode=require
  ```
- During temporary PostgreSQL outages, `PlatformStore` automatically spools telemetry records into `SENTINEL_TELEMETRY_BUFFER_PATH` (SQLite with SHA256 `dedup_key`) and replays them automatically once PostgreSQL reconnects. **LIVE recovery is fail-closed while database persistence is degraded.**

## 3. Running with Docker Compose (ECS / EC2 / Cloud VM Ready)

```bash
docker compose -f docker-compose.prod.yml up -d --build
```

In AWS ECS / Fargate:
- Attach an IAM Task Role containing the read-only discovery/SSM permissions (plus optionally `aws/aws_recovery_iam_policy.json` if arming restricted recovery) so static AWS keys do not need to be baked into containers.

## 4. Activating Restricted Live SSM Docker Recovery (Currently Gated / Safe)

`SentinelReadOnlyDiagnostics` remains strictly read-only. To enable restricted live container restarts ONLY for approved disposable worker containers (`sentinel-validation-worker`):

1. Create the restricted SSM document in `ap-south-1`:
   ```powershell
   aws ssm create-document --profile sentinel-client --region ap-south-1 `
     --name "SentinelRestrictedDockerRecovery" `
     --document-type "Command" `
     --content file://aws/SentinelRestrictedDockerRecovery.json
   ```
2. Attach `aws/aws_recovery_iam_policy.json` to your IAM principal / role.
3. Configure environment variables carefully:
   ```env
   SENTINEL_SSM_LIVE_RECOVERY_ENABLED=true
   SENTINEL_SSM_RECOVERY_DOCUMENT=SentinelRestrictedDockerRecovery
   SENTINEL_APPROVED_RECOVERY_CONTAINERS=sentinel-validation-worker
   ```
   Protected core services (`trivora-edge-1`, `trivora-api-1`, `trivora-web-1`) are blocked by both Python policy enforcement and the SSM document shell guard unless explicitly overridden.

## 5. External Notification Channels (Optional)

- **Slack:** `SENTINEL_SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...`
- **Webhook:** `SENTINEL_WEBHOOK_URL=https://your-webhook.example.com/sentinel`
- **SMTP Email:** `SENTINEL_SMTP_HOST`, `SENTINEL_SMTP_PORT` (`587`), `SENTINEL_SMTP_USER`, `SENTINEL_SMTP_PASSWORD`, `SENTINEL_NOTIFY_EMAIL_TO`
