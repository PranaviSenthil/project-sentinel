# Connecting Your Teammate's Independent Client Application to PROJECT SENTINEL

PROJECT SENTINEL monitors external applications across separate AWS accounts and servers without coupling to their business logic.

## Step 1 — Configure Least-Privilege Cross-Account IAM Role (Target AWS Account)
1. Create an IAM role (e.g. `SentinelCrossAccountMonitor`) in your teammate's AWS account using:
   - Trust policy: `deployment/aws-cross-account-trust-policy.json` (set SENTINEL's controller account ID and a random `ExternalId`).
   - Permissions: `deployment/aws-iam-readonly-policy.json`.
   - Optional Staging Recovery (ONLY on tagged `SentinelManaged=true`, `Environment=staging` resources): `deployment/aws-iam-recovery-policy.json`.

## Step 2 — Register the Application in SENTINEL
1. Sign in to the SENTINEL Dashboard -> **Applications** -> **Register Application**.
2. Enter:
   - Application name (e.g., `Teammate E-Commerce / Banking App`)
   - Health endpoint URL (e.g., `https://<app-domain>/health`)
   - Environment (`STAGING` or `PRODUCTION`), Criticality, Cloud Provider (`AWS`), Region (e.g., `ap-south-1`), and EC2/ECS Resource IDs.

## Step 3 — Connect Integrations
1. Go to **Integrations** -> **Setup Wizard**:
   - **HTTP / HTTPS Web Apps**: Enter the application's `/health` URL -> Click **Save & Test Real Connection**.
   - **AWS EC2 & CloudWatch**: Enter `region` and the cross-account `role_arn` (plus `external_id`) -> Click **Save & Test Real Connection** to discover EC2/ECS resources automatically.
   - **Docker Engine** (if running on an authorized staging host): Configure authenticated remote socket/SSM tunnel and verify `docker:ping`.

## Step 4 — Live Monitoring & Safe Self-Healing Demo
1. Open **Live Monitoring** to observe real HTTP probe latencies, CloudWatch metrics, and host/container health.
2. Under **Automation**, keep `live_execution_enabled=false` for Production and enable an explicit staging policy (`allow_auto_restart=true`) ONLY for the approved disposable staging container/instance.
3. Stopping the staging container triggers: **Detection** -> **4-Agent Adaption Investigation** -> **Deterministic Risk Policy** -> **Authorized Restart** -> **Independent Post-Recovery Verification** -> **Audit Log & Learning Record**.
