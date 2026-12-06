"""AWS Integration Adapter (EC2, EBS, CloudWatch, Alarms, Logs, SSM, CloudTrail, STS AssumeRole)."""

from __future__ import annotations

import asyncio
import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

import boto3
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError, ProfileNotFound

from sentinel.integrations.base import (
    ConnectionTestResult,
    IntegrationAdapter,
    sanitize_untrusted_text,
)
from sentinel.schemas.platform import IntegrationCapabilityState
from sentinel.schemas.taxonomy import (
    EnvironmentType,
    HealthCheckStatus,
    InfrastructureProvider,
    MetricAvailability,
    ResourceStatus,
    ResourceType,
)
from sentinel.schemas.telemetry import (
    EventObservation,
    HealthCheckObservation,
    LogObservation,
    MetricObservation,
    NormalizedTelemetry,
)

LEAST_PRIVILEGE_MONITORING_POLICY: dict[str, Any] = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SentinelEC2AndCloudWatchReadOnly",
            "Effect": "Allow",
            "Action": [
                "sts:GetCallerIdentity",
                "ec2:DescribeInstances",
                "ec2:DescribeInstanceStatus",
                "ec2:DescribeVolumes",
                "cloudwatch:GetMetricStatistics",
                "cloudwatch:ListMetrics",
                "cloudwatch:DescribeAlarms",
                "logs:DescribeLogGroups",
                "logs:FilterLogEvents",
                "cloudtrail:LookupEvents",
                "ssm:DescribeInstanceInformation",
                "ssm:GetDocument",
                "ssm:DescribeDocument",
                "ssm:GetCommandInvocation",
            ],
            "Resource": "*",
        },
        {
            "Sid": "SentinelRestrictedReadOnlyDiagnosticsViaSSM",
            "Effect": "Allow",
            "Action": ["ssm:SendCommand"],
            "Resource": [
                "arn:aws:ec2:*:*:instance/*",
                "arn:aws:ssm:*:*:document/SentinelReadOnlyDiagnostics",
            ],
        },
    ],
}


class AwsMultiServiceAdapter(IntegrationAdapter):
    provider_key = "aws_ec2"
    category = "Cloud infrastructure"

    def _resolve_profile(self, config: dict[str, Any]) -> Optional[str]:
        explicit = str(config.get("aws_profile") or "").strip()
        if explicit:
            return explicit
        env_profile = os.getenv("SENTINEL_AWS_PROFILE", "sentinel-client").strip()
        if env_profile:
            return env_profile
        return None

    def _build_session(self, config: dict[str, Any]) -> boto3.Session:
        region = str(
            config.get("region")
            or os.getenv("SENTINEL_AWS_REGION")
            or "ap-south-1"
        ).strip()
        role_arn = str(config.get("role_arn") or "").strip()
        external_id = str(config.get("external_id") or "").strip()
        explicit_ak = str(config.get("aws_access_key_id") or "").strip()
        explicit_sk = str(config.get("aws_secret_access_key") or "").strip()
        explicit_st = str(config.get("aws_session_token") or os.getenv("AWS_SESSION_TOKEN") or "").strip()
        profile_name = self._resolve_profile(config)

        if explicit_ak or explicit_sk:
            if explicit_ak.startswith("ASIA") and not explicit_st:
                raise ValueError("Temporary AWS STS credentials (ASIA...) require aws_session_token.")
            base_session = boto3.Session(
                aws_access_key_id=explicit_ak or None,
                aws_secret_access_key=explicit_sk or None,
                aws_session_token=explicit_st or None,
                region_name=region,
            )
        elif profile_name:
            # Never silently fall back to unrelated default creds if a named client profile fails.
            base_session = boto3.Session(profile_name=profile_name, region_name=region)
        else:
            env_ak = os.getenv("AWS_ACCESS_KEY_ID", "").strip()
            env_st = os.getenv("AWS_SESSION_TOKEN", "").strip()
            if env_ak.startswith("ASIA") and not env_st:
                raise ValueError("Temporary AWS STS credentials (ASIA...) require AWS_SESSION_TOKEN.")
            base_session = boto3.Session(region_name=region)

        if not base_session.region_name:
            base_session = boto3.Session(
                profile_name=profile_name if not (explicit_ak or explicit_sk) else None,
                region_name=region,
            )

        creds_obj = base_session.get_credentials()
        if creds_obj is None:
            raise NoCredentialsError()
        frozen = creds_obj.get_frozen_credentials()
        if str(frozen.access_key or "").startswith("ASIA") and not str(frozen.token or "").strip():
            raise ValueError("Temporary AWS STS access key (ASIA...) is missing a session token.")

        if role_arn:
            sts = base_session.client("sts", region_name=region)
            assume_kwargs: dict[str, Any] = {
                "RoleArn": role_arn,
                "RoleSessionName": "ProjectSentinelMonitor",
                "DurationSeconds": 900,
            }
            if external_id:
                assume_kwargs["ExternalId"] = external_id
            creds = sts.assume_role(**assume_kwargs)["Credentials"]
            return boto3.Session(
                aws_access_key_id=creds["AccessKeyId"],
                aws_secret_access_key=creds["SecretAccessKey"],
                aws_session_token=creds["SessionToken"],
                region_name=region,
            )
        return base_session

    async def test_connection(self, config: dict[str, Any]) -> ConnectionTestResult:
        def _op() -> ConnectionTestResult:
            profile_name = self._resolve_profile(config)
            try:
                session = self._build_session(config)
            except (ProfileNotFound, NoCredentialsError, ValueError) as exc:
                return ConnectionTestResult(
                    connected=False,
                    capability_state=IntegrationCapabilityState.AWAITING_CREDENTIALS,
                    message=f"AWS credentials unavailable for '{profile_name or 'default'}': {sanitize_untrusted_text(str(exc), 180)}",
                )

            region = str(config.get("region") or session.region_name or "ap-south-1")
            sts = session.client("sts", region_name=region)
            try:
                ident = sts.get_caller_identity()
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code", "Unknown")
                if code in {"ExpiredToken", "ExpiredTokenException"}:
                    return ConnectionTestResult(
                        connected=False,
                        capability_state=IntegrationCapabilityState.AWAITING_CREDENTIALS,
                        message="AWS session token has expired. Refresh temporary STS credentials or use long-term IAM profile credentials.",
                    )
                return ConnectionTestResult(
                    connected=False,
                    capability_state=IntegrationCapabilityState.CONNECTION_FAILED,
                    message=f"AWS caller identity verification failed ({code}).",
                )
            account_id = ident["Account"]
            arn = ident["Arn"]
            if arn.endswith(":root"):
                return ConnectionTestResult(
                    connected=False,
                    capability_state=IntegrationCapabilityState.CONNECTION_FAILED,
                    message=(
                        f"Root AWS credentials rejected (account ***{account_id[-4:]}). "
                        "Configure a restricted IAM identity instead."
                    ),
                    details={"account_suffix": account_id[-4:], "principal_type": "root"},
                )

            verified: list[str] = ["sts:GetCallerIdentity"]
            missing: list[str] = []

            ec2 = session.client("ec2", region_name=region)
            instances: list[dict[str, Any]] = []
            try:
                for res in ec2.describe_instances(MaxResults=25).get("Reservations", []):
                    instances.extend(res.get("Instances", []))
                verified.append("ec2:DescribeInstances")
            except ClientError:
                missing.append("ec2:DescribeInstances")

            try:
                ec2.describe_instance_status(MaxResults=5, IncludeAllInstances=True)
                verified.append("ec2:DescribeInstanceStatus")
            except ClientError:
                missing.append("ec2:DescribeInstanceStatus")

            try:
                ec2.describe_volumes(MaxResults=10)
                verified.append("ec2:DescribeVolumes")
            except ClientError:
                missing.append("ec2:DescribeVolumes")

            cw = session.client("cloudwatch", region_name=region)
            cw_agent_detected = False
            try:
                cw.describe_alarms(MaxRecords=5)
                verified.append("cloudwatch:DescribeAlarms")
            except ClientError:
                missing.append("cloudwatch:DescribeAlarms")

            try:
                metrics_sample = cw.list_metrics(Namespace="CWAgent").get("Metrics", [])
                cw_agent_detected = len(metrics_sample) > 0
                verified.append("cloudwatch:ListMetrics")
            except ClientError:
                missing.append("cloudwatch:ListMetrics")

            try:
                end = datetime.now(timezone.utc)
                if instances:
                    cw.get_metric_statistics(
                        Namespace="AWS/EC2",
                        MetricName="CPUUtilization",
                        Dimensions=[{"Name": "InstanceId", "Value": instances[0]["InstanceId"]}],
                        StartTime=end - timedelta(minutes=15),
                        EndTime=end,
                        Period=300,
                        Statistics=["Average"],
                    )
                verified.append("cloudwatch:GetMetricStatistics")
            except ClientError:
                missing.append("cloudwatch:GetMetricStatistics")

            logs_available = False
            try:
                session.client("logs", region_name=region).describe_log_groups(limit=5)
                verified.append("logs:DescribeLogGroups")
                logs_available = True
            except ClientError:
                missing.append("logs:DescribeLogGroups")

            ssm_count = 0
            ssm_available = False
            ssm_doc_ready = False
            ssm_instances: list[dict[str, Any]] = []
            try:
                ssm_client = session.client("ssm", region_name=region)
                ssm_info = ssm_client.describe_instance_information(MaxResults=25)
                for item in ssm_info.get("InstanceInformationList", []):
                    ssm_instances.append(
                        {
                            "instance_id": item.get("InstanceId"),
                            "ping_status": item.get("PingStatus"),
                            "agent_version": item.get("AgentVersion"),
                            "platform_name": item.get("PlatformName"),
                            "platform_version": item.get("PlatformVersion"),
                            "ip_address": item.get("IPAddress"),
                            "computer_name": item.get("ComputerName"),
                        }
                    )
                ssm_count = len(ssm_instances)
                verified.append("ssm:DescribeInstanceInformation")
                ssm_available = True
                try:
                    doc = ssm_client.describe_document(Name="SentinelReadOnlyDiagnostics").get("Document", {})
                    if doc.get("Status") == "Active":
                        ssm_doc_ready = True
                        verified.append("ssm:DescribeDocument:SentinelReadOnlyDiagnostics")
                except ClientError:
                    missing.append("ssm:DescribeDocument")
            except ClientError:
                missing.append("ssm:DescribeInstanceInformation")

            cloudtrail_available = False
            try:
                session.client("cloudtrail", region_name=region).lookup_events(MaxResults=1)
                verified.append("cloudtrail:LookupEvents")
                cloudtrail_available = True
            except ClientError:
                missing.append("cloudtrail:LookupEvents")

            principal_name = arn.split(":", 5)[-1]
            return ConnectionTestResult(
                connected=True,
                capability_state=IntegrationCapabilityState.CONNECTED_AND_VERIFIED,
                message=(
                    f"AWS verified ({principal_name} in ***{account_id[-4:]}, {region}). "
                    f"{len(instances)} EC2 instance(s); SSM={ssm_available}, CWLogs={logs_available}, CWAgent={cw_agent_detected}."
                ),
                verified_permissions=verified,
                discovered_count=len(instances),
                details={
                    "account_suffix": account_id[-4:],
                    "principal": principal_name,
                    "profile_name": profile_name or "default_env",
                    "region": region,
                    "ec2_count": len(instances),
                    "ssm_available": ssm_available,
                    "ssm_managed_count": ssm_count,
                    "ssm_document_ready": ssm_doc_ready,
                    "ssm_document_name": "SentinelReadOnlyDiagnostics",
                    "ssm_instances": ssm_instances,
                    "logs_available": logs_available,
                    "cloudtrail_available": cloudtrail_available,
                    "cw_agent_detected": cw_agent_detected,
                    "missing_permissions": missing,
                    "recommended_iam_policy": LEAST_PRIVILEGE_MONITORING_POLICY if missing else None,
                },
            )

        try:
            return await asyncio.to_thread(_op)
        except Exception as exc:
            return ConnectionTestResult(
                connected=False,
                capability_state=IntegrationCapabilityState.CONNECTION_FAILED,
                message=f"AWS connection failed: {sanitize_untrusted_text(str(exc), 200)}",
            )

    async def discover_resources(self, config: dict[str, Any]) -> list[dict[str, Any]]:
        def _op() -> list[dict[str, Any]]:
            session = self._build_session(config)
            region = str(config.get("region") or session.region_name or "ap-south-1")
            ident = session.client("sts", region_name=region).get_caller_identity()
            account_suffix = ident["Account"][-4:]
            discovered: list[dict[str, Any]] = []

            ec2 = session.client("ec2", region_name=region)
            statuses_by_id: dict[str, dict[str, Any]] = {}
            try:
                for st in ec2.describe_instance_status(IncludeAllInstances=True).get("InstanceStatuses", []):
                    statuses_by_id[st["InstanceId"]] = st
            except Exception:
                pass

            inst_ids: list[str] = []
            for res in ec2.describe_instances(MaxResults=25).get("Reservations", []):
                for inst in res.get("Instances", []):
                    iid = inst["InstanceId"]
                    inst_ids.append(iid)
                    name = next(
                        (t["Value"] for t in inst.get("Tags", []) if t["Key"] == "Name"),
                        iid,
                    )
                    state = inst.get("State", {}).get("Name", "unknown").upper()
                    mapped_status = (
                        ResourceStatus.RUNNING.value
                        if state == "RUNNING"
                        else (ResourceStatus.STOPPED.value if state == "STOPPED" else ResourceStatus.UNKNOWN.value)
                    )
                    st_info = statuses_by_id.get(iid, {})
                    sys_status = st_info.get("SystemStatus", {}).get("Status")
                    inst_status = st_info.get("InstanceStatus", {}).get("Status")
                    if mapped_status == ResourceStatus.RUNNING.value and (
                        (sys_status and sys_status != "ok") or (inst_status and inst_status != "ok")
                    ):
                        mapped_status = ResourceStatus.UNHEALTHY.value

                    vol_ids = [
                        b.get("Ebs", {}).get("VolumeId")
                        for b in inst.get("BlockDeviceMappings", [])
                        if b.get("Ebs", {}).get("VolumeId")
                    ]
                    discovered.append(
                        {
                            "external_resource_id": iid,
                            "name": name,
                            "resource_type": ResourceType.EC2_INSTANCE.value,
                            "provider": InfrastructureProvider.AWS.value,
                            "region": region,
                            "environment": config.get("environment", "TESTING"),
                            "health_status": mapped_status,
                            "monitoring_status": "HEALTHY" if mapped_status == ResourceStatus.RUNNING.value else "CRITICAL",
                            "permissions_verified": True,
                            "metadata": {
                                "account_suffix": account_suffix,
                                "instance_type": inst.get("InstanceType"),
                                "aws_state": state,
                                "public_ip": inst.get("PublicIpAddress"),
                                "private_ip": inst.get("PrivateIpAddress"),
                                "availability_zone": inst.get("Placement", {}).get("AvailabilityZone"),
                                "launch_time": inst.get("LaunchTime").isoformat() if inst.get("LaunchTime") else None,
                                "system_status": sys_status,
                                "instance_status": inst_status,
                                "attached_volumes": vol_ids,
                                "tags": {t["Key"]: t["Value"] for t in inst.get("Tags", [])},
                            },
                        }
                    )

            # Discover attached EBS volumes cleanly
            if inst_ids:
                try:
                    vols = ec2.describe_volumes(
                        Filters=[{"Name": "attachment.instance-id", "Values": inst_ids}]
                    ).get("Volumes", [])
                    for vol in vols:
                        vid = vol["VolumeId"]
                        att_inst = (vol.get("Attachments") or [{}])[0].get("InstanceId")
                        vstate = str(vol.get("State") or "unknown").upper()
                        discovered.append(
                            {
                                "external_resource_id": vid,
                                "name": f"EBS {vid} ({vol.get('Size')}GB {vol.get('VolumeType')})",
                                "resource_type": ResourceType.HOST_DISK.value,
                                "provider": InfrastructureProvider.AWS.value,
                                "region": region,
                                "environment": config.get("environment", "TESTING"),
                                "health_status": ResourceStatus.HEALTHY.value if vstate == "IN-USE" else ResourceStatus.UNKNOWN.value,
                                "monitoring_status": "HEALTHY" if vstate == "IN-USE" else "WARNING",
                                "permissions_verified": True,
                                "metadata": {
                                    "account_suffix": account_suffix,
                                    "attached_instance_id": att_inst,
                                    "size_gb": vol.get("Size"),
                                    "volume_type": vol.get("VolumeType"),
                                    "iops": vol.get("Iops"),
                                    "state": vstate,
                                },
                            }
                        )
                except Exception:
                    pass

            # Optional ECS cluster discovery if configured
            cluster = config.get("cluster")
            if cluster:
                ecs = session.client("ecs", region_name=region)
                arns = ecs.list_services(cluster=cluster, maxResults=20).get("serviceArns", [])
                if arns:
                    for svc in ecs.describe_services(cluster=cluster, services=arns).get("services", []):
                        discovered.append(
                            {
                                "external_resource_id": svc["serviceName"],
                                "name": svc["serviceName"],
                                "resource_type": ResourceType.ECS_TASK.value,
                                "provider": InfrastructureProvider.AWS.value,
                                "region": region,
                                "environment": config.get("environment", "STAGING"),
                                "health_status": ResourceStatus.RUNNING.value if svc.get("runningCount", 0) > 0 else ResourceStatus.DEGRADED.value,
                                "monitoring_status": "HEALTHY",
                                "permissions_verified": True,
                                "metadata": {
                                    "cluster": cluster,
                                    "desired_count": svc.get("desiredCount"),
                                    "running_count": svc.get("runningCount"),
                                },
                            }
                        )
            return discovered

        return await asyncio.to_thread(_op)

    def _fetch_cw_latest(
        self,
        cw: Any,
        *,
        namespace: str,
        metric_name: str,
        dimensions: list[dict[str, str]],
        stat: str,
        start: datetime,
        end: datetime,
        period: int = 300,
    ) -> Optional[tuple[float, datetime]]:
        pts = cw.get_metric_statistics(
            Namespace=namespace,
            MetricName=metric_name,
            Dimensions=dimensions,
            StartTime=start,
            EndTime=end,
            Period=period,
            Statistics=[stat],
        ).get("Datapoints", [])
        if not pts:
            return None
        latest = sorted(pts, key=lambda d: d["Timestamp"])[-1]
        ts = latest["Timestamp"]
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        return round(float(latest[stat]), 2), ts.astimezone(timezone.utc)

    async def collect_historical_telemetry(
        self,
        config: dict[str, Any],
        *,
        application_id: Optional[str],
        resource_id: str,
        environment: str,
        hours: int = 24,
    ) -> list[dict[str, Any]]:
        """Pull real CloudWatch historical datapoints preserving original AWS timestamps."""
        def _op() -> list[dict[str, Any]]:
            session = self._build_session(config)
            region = str(config.get("region") or session.region_name or "ap-south-1")
            cw = session.client("cloudwatch", region_name=region)

            clamped_hours = max(1, min(int(hours), 720))
            end = datetime.now(timezone.utc)
            start = end - timedelta(hours=clamped_hours)
            period = 300 if clamped_hours <= 24 else (900 if clamped_hours <= 168 else 3600)

            metric_specs = [
                ("CPUUtilization", "Average", "cpu_utilization", "percent"),
                ("NetworkIn", "Sum", "network_in_bytes", "bytes"),
                ("NetworkOut", "Sum", "network_out_bytes", "bytes"),
                ("NetworkPacketsIn", "Sum", "network_packets_in", "packets"),
                ("NetworkPacketsOut", "Sum", "network_packets_out", "packets"),
                ("EBSReadOps", "Sum", "ebs_read_ops", "count"),
                ("EBSWriteOps", "Sum", "ebs_write_ops", "count"),
                ("EBSReadBytes", "Sum", "ebs_read_bytes", "bytes"),
                ("EBSWriteBytes", "Sum", "ebs_write_bytes", "bytes"),
                ("StatusCheckFailed", "Maximum", "ec2_status_check_failed", "count"),
            ]
            records: list[dict[str, Any]] = []
            for cw_name, stat, canonical_name, unit in metric_specs:
                pts = cw.get_metric_statistics(
                    Namespace="AWS/EC2",
                    MetricName=cw_name,
                    Dimensions=[{"Name": "InstanceId", "Value": resource_id}],
                    StartTime=start,
                    EndTime=end,
                    Period=period,
                    Statistics=[stat],
                ).get("Datapoints", [])
                for pt in sorted(pts, key=lambda d: d["Timestamp"]):
                    ts = pt["Timestamp"]
                    if ts.tzinfo is None:
                        ts = ts.replace(tzinfo=timezone.utc)
                    ts_utc = ts.astimezone(timezone.utc)
                    val = round(float(pt[stat]), 2)
                    records.append(
                        {
                            "application_id": application_id,
                            "resource_id": resource_id,
                            "evidence_id": f"ev-hist-{canonical_name[:12]}-{int(ts_utc.timestamp())}",
                            "observation_type": "METRIC",
                            "metric_name": canonical_name,
                            "numeric_value": val,
                            "unit": unit,
                            "availability": MetricAvailability.PRESENT.value,
                            "freshness_status": "FRESH",
                            "source": InfrastructureProvider.AWS.value,
                            "environment": environment,
                            "simulated": False,
                            "observed_at": ts_utc,
                            "payload": {
                                "name": canonical_name,
                                "aws_namespace": "AWS/EC2",
                                "aws_metric": cw_name,
                                "statistic": stat,
                                "period_seconds": period,
                                "value": val,
                                "unit": unit,
                            },
                        }
                    )
            return records

        return await asyncio.to_thread(_op)

    async def collect_telemetry(
        self,
        config: dict[str, Any],
        *,
        application_id: str,
        application_name: str,
        environment: str,
        resource_id: Optional[str] = None,
    ) -> NormalizedTelemetry:
        def _op() -> NormalizedTelemetry:
            session = self._build_session(config)
            region = str(config.get("region") or session.region_name or "ap-south-1")
            target_id = str(resource_id or config.get("instance_id") or "").strip()
            unavailable: list[str] = []
            metrics: list[MetricObservation] = []
            health_checks: list[HealthCheckObservation] = []
            events: list[EventObservation] = []
            logs_out: list[LogObservation] = []
            res_status = ResourceStatus.UNKNOWN

            if target_id.startswith("i-"):
                ec2 = session.client("ec2", region_name=region)
                desc = ec2.describe_instances(InstanceIds=[target_id])
                inst = desc["Reservations"][0]["Instances"][0]
                state = inst["State"]["Name"].upper()
                res_status = (
                    ResourceStatus.RUNNING
                    if state == "RUNNING"
                    else (ResourceStatus.STOPPED if state == "STOPPED" else ResourceStatus.UNHEALTHY)
                )

                statuses = ec2.describe_instance_status(
                    InstanceIds=[target_id], IncludeAllInstances=True
                ).get("InstanceStatuses", [])
                if statuses:
                    st = statuses[0]
                    sys_ok = st.get("SystemStatus", {}).get("Status") == "ok"
                    inst_ok = st.get("InstanceStatus", {}).get("Status") == "ok"
                    ebs_ok = st.get("AttachedEbsStatus", {}).get("Status", "ok") == "ok"
                    hc_state = (
                        HealthCheckStatus.PASS
                        if (sys_ok and inst_ok and ebs_ok)
                        else (HealthCheckStatus.UNKNOWN if state == "STOPPED" else HealthCheckStatus.FAIL)
                    )
                    if state == "RUNNING" and hc_state == HealthCheckStatus.FAIL:
                        res_status = ResourceStatus.UNHEALTHY
                    health_checks.append(
                        HealthCheckObservation(
                            evidence_id=f"ev-ec2-st-{uuid.uuid4().hex[:6]}",
                            name="ec2-status-checks",
                            status=hc_state,
                            message=(
                                f"InstanceState={state}, SystemStatus={st.get('SystemStatus', {}).get('Status')}, "
                                f"InstanceStatus={st.get('InstanceStatus', {}).get('Status')}, "
                                f"EbsStatus={st.get('AttachedEbsStatus', {}).get('Status')}"
                            ),
                        )
                    )

                cw = session.client("cloudwatch", region_name=region)
                end = datetime.now(timezone.utc)
                start = end - timedelta(minutes=20)
                dims = [{"Name": "InstanceId", "Value": target_id}]

                cw_specs = [
                    ("CPUUtilization", "Average", "cpu_utilization", "percent", 85.0),
                    ("NetworkIn", "Sum", "network_in_bytes", "bytes", None),
                    ("NetworkOut", "Sum", "network_out_bytes", "bytes", None),
                    ("NetworkPacketsIn", "Sum", "network_packets_in", "packets", None),
                    ("NetworkPacketsOut", "Sum", "network_packets_out", "packets", None),
                    ("EBSReadOps", "Sum", "ebs_read_ops", "count", None),
                    ("EBSWriteOps", "Sum", "ebs_write_ops", "count", None),
                    ("EBSReadBytes", "Sum", "ebs_read_bytes", "bytes", None),
                    ("EBSWriteBytes", "Sum", "ebs_write_bytes", "bytes", None),
                    ("StatusCheckFailed", "Maximum", "ec2_status_check_failed", "count", 1.0),
                ]
                for cw_metric, stat, out_name, unit, threshold in cw_specs:
                    try:
                        res = self._fetch_cw_latest(
                            cw,
                            namespace="AWS/EC2",
                            metric_name=cw_metric,
                            dimensions=dims,
                            stat=stat,
                            start=start,
                            end=end,
                        )
                        if res is not None:
                            val, ts_utc = res
                            metrics.append(
                                MetricObservation(
                                    evidence_id=f"ev-ec2-{out_name[:10]}-{int(ts_utc.timestamp())}",
                                    name=out_name,
                                    value=val,
                                    unit=unit,
                                    threshold=threshold,
                                    timestamp=ts_utc,
                                )
                            )
                        elif cw_metric == "CPUUtilization":
                            unavailable.append("CloudWatch AWS/EC2 CPUUtilization datapoints empty")
                            metrics.append(
                                MetricObservation(
                                    evidence_id=f"ev-ec2-cpu-missing-{uuid.uuid4().hex[:6]}",
                                    name="cpu_utilization",
                                    value=None,
                                    unit="percent",
                                    availability=MetricAvailability.MISSING,
                                )
                            )
                    except (ClientError, BotoCoreError) as exc:
                        unavailable.append(f"CW {cw_metric}: {sanitize_untrusted_text(str(exc), 100)}")

                # Check CloudWatch Alarms cleanly
                try:
                    for al in cw.describe_alarms(MaxRecords=20).get("MetricAlarms", []):
                        if al.get("StateValue") == "ALARM":
                            events.append(
                                EventObservation(
                                    evidence_id=f"ev-cw-alarm-{uuid.uuid4().hex[:6]}",
                                    event_type="CLOUDWATCH_ALARM",
                                    summary=f"Alarm {al['AlarmName']} triggered on {al.get('MetricName')}",
                                    severity="CRITICAL",
                                    source="aws/cloudwatch",
                                )
                            )
                except ClientError:
                    pass

                # Optional CloudWatch Logs only if configured & authorized
                log_group = str(config.get("log_group") or "").strip()
                if log_group:
                    try:
                        logs_client = session.client("logs", region_name=region)
                        ev_resp = logs_client.filter_log_events(
                            logGroupName=log_group,
                            startTime=int(start.timestamp() * 1000),
                            limit=15,
                        )
                        for ev in ev_resp.get("events", []):
                            msg_txt = sanitize_untrusted_text(str(ev.get("message", "")), 400)
                            logs_out.append(
                                LogObservation(
                                    evidence_id=f"ev-cwl-{uuid.uuid4().hex[:6]}",
                                    level="ERROR" if "error" in msg_txt.lower() else "INFO",
                                    source=f"cloudwatch/{log_group}",
                                    message=msg_txt,
                                )
                            )
                    except ClientError as exc:
                        unavailable.append(f"CloudWatch Logs denied/unavailable: {sanitize_untrusted_text(str(exc), 120)}")

            return NormalizedTelemetry(
                telemetry_id=f"tel-aws-{uuid.uuid4().hex[:10]}",
                service_id=application_id,
                service_name=application_name,
                resource_id=target_id or "aws-account",
                resource_type=ResourceType.EC2_INSTANCE,
                provider=InfrastructureProvider.AWS,
                environment=EnvironmentType(environment) if environment in EnvironmentType._value2member_map_ else EnvironmentType.UNKNOWN,
                resource_status=res_status,
                metrics=metrics,
                health_checks=health_checks,
                events=events,
                logs=logs_out,
                unavailable_signals=unavailable,
                simulated=False,
            )

        return await asyncio.to_thread(_op)

    async def collect_ssm_diagnostics(
        self,
        config: dict[str, Any],
        *,
        instance_id: str,
        application_id: str,
        application_name: str,
        environment: str,
        memory_threshold_pct: float = 90.0,
        disk_threshold_pct: float = 90.0,
        cpu_threshold_pct: float = 85.0,
        prior_resources_by_ext_id: Optional[dict[str, dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        """Run ONLY SentinelReadOnlyDiagnostics via Boto3 SSM and normalize host + Docker telemetry."""
        from sentinel.integrations.ssm_diagnostics import (
            AUTHORIZED_SSM_DOCUMENT,
            build_ssm_normalized_telemetry,
            execute_restricted_ssm_diagnostics_sync,
        )

        def _op() -> tuple[dict[str, Any], dict[str, Any], str]:
            session = self._build_session(config)
            region = str(config.get("region") or session.region_name or "ap-south-1")
            diag = execute_restricted_ssm_diagnostics_sync(
                session,
                instance_id=instance_id,
                region=region,
            )
            normalized = build_ssm_normalized_telemetry(
                diag,
                instance_id=instance_id,
                region=region,
                application_id=application_id,
                application_name=application_name,
                environment=environment,
                memory_threshold_pct=memory_threshold_pct,
                disk_threshold_pct=disk_threshold_pct,
                cpu_threshold_pct=cpu_threshold_pct,
                prior_resources_by_ext_id=prior_resources_by_ext_id,
            )
            return diag, normalized, AUTHORIZED_SSM_DOCUMENT

        diag, normalized, doc_name = await asyncio.to_thread(_op)
        return {
            "document_name": doc_name,
            "diag": diag,
            **normalized,
        }

    def supported_recovery_actions(self) -> list[str]:
        return ["COLLECT_DIAGNOSTICS", "SCALE_EC2_AUTOSCALING", "REBOOT_EC2_INSTANCE", "SCALE_ECS_SERVICE"]

    async def verify_permissions(self, config: dict[str, Any]) -> dict[str, Any]:
        conn = await self.test_connection(config)
        return {
            "connected": conn.connected,
            "verified_permissions": conn.verified_permissions,
            "missing_permissions": conn.details.get("missing_permissions", []),
            "ssm_managed_count": conn.details.get("ssm_managed_count", 0),
            "cw_agent_detected": conn.details.get("cw_agent_detected", False),
        }

    async def verify_recovery(self, config: dict[str, Any], resource_id: str) -> dict[str, Any]:
        tel = await self.collect_telemetry(
            config,
            application_id="verify",
            application_name="verify",
            environment="TESTING",
            resource_id=resource_id,
        )
        ok = tel.resource_status == ResourceStatus.RUNNING and all(
            hc.status == HealthCheckStatus.PASS for hc in tel.health_checks
        )
        return {"verified": ok, "resource_status": tel.resource_status.value}
