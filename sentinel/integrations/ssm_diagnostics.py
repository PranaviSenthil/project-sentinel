"""Restricted AWS SSM diagnostic collector and parser for SentinelReadOnlyDiagnostics."""

from __future__ import annotations

import asyncio
import math
import os
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from botocore.exceptions import BotoCoreError, ClientError

from sentinel.integrations.base import sanitize_untrusted_text
from sentinel.schemas.taxonomy import (
    EnvironmentType,
    HealthCheckStatus,
    InfrastructureProvider,
    MetricAvailability,
    ResourceStatus,
    ResourceType,
)
from sentinel.schemas.telemetry import (
    HealthCheckObservation,
    MetricObservation,
    NormalizedTelemetry,
)

AUTHORIZED_SSM_DOCUMENT = "SentinelReadOnlyDiagnostics"

_ONE_SHOT_IMAGES = frozenset({"hello-world", "busybox", "curlimages/curl"})
_ONE_SHOT_NAME_TOKENS = ("hello", "init", "migrate", "migration", "seed", "bootstrap", "one-shot", "oneshot")

_SIZE_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([a-zA-Z]+)?\s*$")
_UPTIME_LOAD_RE = re.compile(
    r"load average[s]?:\s*([0-9]+(?:\.[0-9]+)?),\s*([0-9]+(?:\.[0-9]+)?),\s*([0-9]+(?:\.[0-9]+)?)",
    re.IGNORECASE,
)
_UPTIME_BODY_RE = re.compile(r"up\s+(.+?),\s+(\d+)\s+user", re.IGNORECASE)
_ISO_DURATION_RE = re.compile(r"^PT(?:(\d+(?:\.\d+)?)M)?(?:(\d+(?:\.\d+)?)S)?$", re.IGNORECASE)
_EXITED_CODE_RE = re.compile(r"Exited\s*\((\d+)\)", re.IGNORECASE)
_INSTANCE_LOCKS: dict[str, threading.Lock] = {}
_INSTANCE_LOCKS_GUARD = threading.Lock()


def _get_instance_lock(instance_id: str) -> threading.Lock:
    with _INSTANCE_LOCKS_GUARD:
        if instance_id not in _INSTANCE_LOCKS:
            _INSTANCE_LOCKS[instance_id] = threading.Lock()
        return _INSTANCE_LOCKS[instance_id]


def _parse_iso_elapsed_ms(raw: Optional[str], fallback_ms: float) -> float:
    if not raw:
        return round(fallback_ms, 2)
    m = _ISO_DURATION_RE.match(raw.strip())
    if not m:
        return round(fallback_ms, 2)
    mins = float(m.group(1) or 0.0)
    secs = float(m.group(2) or 0.0)
    return round((mins * 60.0 + secs) * 1000.0, 2)


def _parse_size_bytes(raw: str) -> Optional[float]:
    m = _SIZE_RE.match(raw or "")
    if not m:
        return None
    val = float(m.group(1))
    unit = (m.group(2) or "B").lower()
    factors = {
        "b": 1.0,
        "k": 1024.0,
        "kb": 1000.0,
        "ki": 1024.0,
        "kib": 1024.0,
        "m": 1024.0**2,
        "mb": 1000.0**2,
        "mi": 1024.0**2,
        "mib": 1024.0**2,
        "g": 1024.0**3,
        "gb": 1000.0**3,
        "gi": 1024.0**3,
        "gib": 1024.0**3,
        "t": 1024.0**4,
        "tb": 1000.0**4,
        "ti": 1024.0**4,
        "tib": 1024.0**4,
    }
    factor = factors.get(unit)
    if factor is None:
        return None
    return val * factor


def _bytes_to_mb(val_bytes: Optional[float]) -> Optional[float]:
    if val_bytes is None:
        return None
    return round(val_bytes / (1024.0**2), 2)


def _bytes_to_gb(val_bytes: Optional[float]) -> Optional[float]:
    if val_bytes is None:
        return None
    return round(val_bytes / (1024.0**3), 2)


def _parse_uptime_duration_seconds(uptime_str: str) -> Optional[int]:
    total_s = 0
    matched = False
    day_m = re.search(r"(\d+)\s+day", uptime_str)
    if day_m:
        total_s += int(day_m.group(1)) * 86400
        matched = True
    hm_m = re.search(r"(\d+):(\d+)", uptime_str)
    if hm_m:
        total_s += int(hm_m.group(1)) * 3600 + int(hm_m.group(2)) * 60
        matched = True
    min_m = re.search(r"(\d+)\s+min", uptime_str)
    if min_m and not hm_m:
        total_s += int(min_m.group(1)) * 60
        matched = True
    return total_s if matched else None


def _slice_fixed_columns(header: str, rows: list[str], col_names: list[str]) -> list[dict[str, str]]:
    positions: list[tuple[str, int]] = []
    for name in col_names:
        idx = header.find(name)
        if idx == -1:
            return []
        positions.append((name, idx))
    positions.sort(key=lambda x: x[1])
    parsed_rows: list[dict[str, str]] = []
    for line in rows:
        if not line.strip():
            continue
        item: dict[str, str] = {}
        for idx, (col, start) in enumerate(positions):
            end = positions[idx + 1][1] if idx + 1 < len(positions) else None
            val = line[start:end].strip() if start < len(line) else ""
            item[col] = val
        parsed_rows.append(item)
    return parsed_rows


def classify_docker_container(
    container: dict[str, Any],
    prior_resource: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Differentiate long-running application containers from completed one-shot containers."""
    state = str(container.get("state") or "unknown").lower()
    exit_code = container.get("exit_code")
    health = str(container.get("health_status") or "").lower() or None
    image_name = str(container.get("image_name") or "").lower()
    command = str(container.get("command") or "").lower()
    ports = container.get("ports") or []
    name = str(container.get("name") or "").lower()

    prior_meta = (prior_resource or {}).get("metadata") or {}
    prior_role = str(prior_meta.get("lifecycle_kind") or "")
    was_running_service = (
        prior_role == "LONG_RUNNING_SERVICE"
        or str((prior_resource or {}).get("health_status") or "").upper() in {"RUNNING", "HEALTHY"}
        and prior_role != "ONE_SHOT_COMPLETED"
    )

    is_known_oneshot = (
        image_name in _ONE_SHOT_IMAGES
        or command.strip('" ').startswith("/hello")
        or any(tok in name for tok in _ONE_SHOT_NAME_TOKENS)
    )
    approved_workers = {
        c.strip().lower()
        for c in os.getenv("SENTINEL_APPROVED_RECOVERY_CONTAINERS", "").split(",")
        if c.strip()
    }
    explicitly_managed_worker = name in approved_workers
    if explicitly_managed_worker or (was_running_service and not any(tok in name for tok in _ONE_SHOT_NAME_TOKENS)):
        is_known_oneshot = False
    looks_like_service = bool(
        ports
        or health in {"healthy", "unhealthy", "starting"}
        or was_running_service
        or explicitly_managed_worker
    )

    if state == "exited" and exit_code == 0 and (is_known_oneshot or not looks_like_service):
        return {
            "lifecycle_kind": "ONE_SHOT_COMPLETED",
            "resource_status": ResourceStatus.HEALTHY.value,
            "monitoring_status": "HEALTHY",
            "display_state": "COMPLETED (exit 0)",
            "is_anomaly": False,
        }
    if state in {"exited", "dead"}:
        return {
            "lifecycle_kind": "LONG_RUNNING_SERVICE",
            "resource_status": ResourceStatus.EXITED.value,
            "monitoring_status": "CRITICAL",
            "display_state": f"EXITED (code {exit_code if exit_code is not None else '?'})",
            "is_anomaly": True,
        }
    if state == "restarting":
        return {
            "lifecycle_kind": "LONG_RUNNING_SERVICE",
            "resource_status": ResourceStatus.CRASH_LOOP.value,
            "monitoring_status": "CRITICAL",
            "display_state": "RESTARTING",
            "is_anomaly": True,
        }
    if state == "running" and health == "unhealthy":
        return {
            "lifecycle_kind": "LONG_RUNNING_SERVICE",
            "resource_status": ResourceStatus.DEGRADED.value,
            "monitoring_status": "CRITICAL",
            "display_state": "RUNNING (unhealthy)",
            "is_anomaly": True,
        }
    if state == "running":
        return {
            "lifecycle_kind": "LONG_RUNNING_SERVICE",
            "resource_status": ResourceStatus.RUNNING.value,
            "monitoring_status": "HEALTHY",
            "display_state": f"RUNNING ({health})" if health else "RUNNING",
            "is_anomaly": False,
        }
    return {
        "lifecycle_kind": "LONG_RUNNING_SERVICE",
        "resource_status": ResourceStatus.UNKNOWN.value,
        "monitoring_status": "WARNING",
        "display_state": state.upper(),
        "is_anomaly": False,
    }


def parse_sentinel_diagnostic_output(raw_stdout: str) -> dict[str, Any]:
    """Parse exact stdout produced by SentinelReadOnlyDiagnostics without fabricating missing values."""
    lines = [ln.rstrip("\r") for ln in (raw_stdout or "").splitlines()]
    hostname: Optional[str] = None
    uptime_info: dict[str, Any] = {}
    memory_info: dict[str, Any] = {}
    filesystems: list[dict[str, Any]] = []
    containers_ps: list[dict[str, Any]] = []
    stats_by_id: dict[str, dict[str, Any]] = {}
    stats_by_name: dict[str, dict[str, Any]] = {}

    idx = 0
    n = len(lines)
    while idx < n:
        ln = lines[idx].strip()
        if not ln:
            idx += 1
            continue

        # 1. uptime line
        if "load average" in ln.lower() and " up " in ln.lower():
            m_load = _UPTIME_LOAD_RE.search(ln)
            m_up = _UPTIME_BODY_RE.search(ln)
            if m_up:
                up_txt = m_up.group(1).strip()
                uptime_info["uptime_text"] = up_txt
                uptime_info["users_count"] = int(m_up.group(2))
                uptime_info["uptime_seconds"] = _parse_uptime_duration_seconds(up_txt)
            if m_load:
                uptime_info["load_avg_1m"] = round(float(m_load.group(1)), 2)
                uptime_info["load_avg_5m"] = round(float(m_load.group(2)), 2)
                uptime_info["load_avg_15m"] = round(float(m_load.group(3)), 2)
            idx += 1
            continue

        # 2. free -m table
        if ln.startswith("total") and "used" in ln and "free" in ln:
            idx += 1
            while idx < n:
                fln = lines[idx].strip()
                if fln.startswith("Mem:"):
                    parts = fln.split()
                    if len(parts) >= 7:
                        tot = float(parts[1])
                        used = float(parts[2])
                        free = float(parts[3])
                        shared = float(parts[4])
                        buff_cache = float(parts[5])
                        avail = float(parts[6])
                        memory_info.update(
                            {
                                "mem_total_mb": tot,
                                "mem_used_mb": used,
                                "mem_free_mb": free,
                                "mem_shared_mb": shared,
                                "mem_buff_cache_mb": buff_cache,
                                "mem_available_mb": avail,
                                "mem_utilization_percent": round((used / tot) * 100.0, 2) if tot > 0 else None,
                            }
                        )
                    elif len(parts) >= 4:
                        tot = float(parts[1])
                        used = float(parts[2])
                        free = float(parts[3])
                        memory_info.update(
                            {
                                "mem_total_mb": tot,
                                "mem_used_mb": used,
                                "mem_free_mb": free,
                                "mem_available_mb": free,
                                "mem_utilization_percent": round((used / tot) * 100.0, 2) if tot > 0 else None,
                            }
                        )
                elif fln.startswith("Swap:"):
                    parts = fln.split()
                    if len(parts) >= 4:
                        stot = float(parts[1])
                        sused = float(parts[2])
                        sfree = float(parts[3])
                        memory_info.update(
                            {
                                "swap_total_mb": stot,
                                "swap_used_mb": sused,
                                "swap_free_mb": sfree,
                                "swap_utilization_percent": round((sused / stot) * 100.0, 2) if stot > 0 else 0.0,
                            }
                        )
                    idx += 1
                    break
                else:
                    break
                idx += 1
            continue

        # 3. df -h table
        if ln.startswith("Filesystem") and "Mounted on" in ln:
            idx += 1
            while idx < n:
                dln = lines[idx].strip()
                if not dln or dln.startswith("CONTAINER ID"):
                    break
                parts = dln.split(maxsplit=5)
                if len(parts) >= 6:
                    fs_name, size_s, used_s, avail_s, pct_s, mount = parts
                    pct_num = None
                    try:
                        pct_num = float(pct_s.rstrip("%"))
                    except ValueError:
                        pass
                    filesystems.append(
                        {
                            "filesystem": fs_name,
                            "size_raw": size_s,
                            "used_raw": used_s,
                            "avail_raw": avail_s,
                            "size_gb": _bytes_to_gb(_parse_size_bytes(size_s)),
                            "used_gb": _bytes_to_gb(_parse_size_bytes(used_s)),
                            "avail_gb": _bytes_to_gb(_parse_size_bytes(avail_s)),
                            "use_percent": pct_num,
                            "mounted_on": mount,
                        }
                    )
                idx += 1
            continue

        # 4. docker ps -a table
        if ln.startswith("CONTAINER ID") and "IMAGE" in ln and "NAMES" in ln:
            hdr = lines[idx]
            idx += 1
            ps_rows: list[str] = []
            while idx < n:
                pln = lines[idx]
                if not pln.strip() or (pln.strip().startswith("CONTAINER ID") and "CPU %" in pln):
                    break
                ps_rows.append(pln)
                idx += 1
            for row in _slice_fixed_columns(
                hdr,
                ps_rows,
                ["CONTAINER ID", "IMAGE", "COMMAND", "CREATED", "STATUS", "PORTS", "NAMES"],
            ):
                img = row.get("IMAGE", "")
                if ":" in img:
                    img_name, img_ver = img.rsplit(":", 1)
                else:
                    img_name, img_ver = img, "latest"
                raw_st = row.get("STATUS", "")
                raw_st_lower = raw_st.lower()
                health = None
                if "(healthy)" in raw_st_lower:
                    health = "healthy"
                elif "(unhealthy)" in raw_st_lower:
                    health = "unhealthy"
                elif "(health: starting)" in raw_st_lower:
                    health = "starting"

                exit_code = None
                m_exit = _EXITED_CODE_RE.search(raw_st)
                if m_exit:
                    state = "exited"
                    exit_code = int(m_exit.group(1))
                elif raw_st_lower.startswith("up"):
                    state = "running"
                elif raw_st_lower.startswith("restarting"):
                    state = "restarting"
                elif raw_st_lower.startswith("paused"):
                    state = "paused"
                else:
                    state = "unknown"

                uptime_text = None
                if raw_st_lower.startswith("up "):
                    uptime_text = re.sub(r"\s*\([^)]*\)\s*$", "", raw_st[3:]).strip()

                ports_raw = row.get("PORTS", "")
                ports = [p.strip() for p in ports_raw.split(",") if p.strip()] if ports_raw else []
                containers_ps.append(
                    {
                        "container_id": row.get("CONTAINER ID", ""),
                        "name": row.get("NAMES", ""),
                        "image": img,
                        "image_name": img_name,
                        "image_version": img_ver,
                        "command": row.get("COMMAND", ""),
                        "created": row.get("CREATED", ""),
                        "raw_status": raw_st,
                        "state": state,
                        "health_status": health,
                        "exit_code": exit_code,
                        "uptime_text": uptime_text,
                        "ports": ports,
                    }
                )
            continue

        # 5. docker stats --no-stream table
        if ln.startswith("CONTAINER ID") and "CPU %" in ln:
            hdr = lines[idx]
            idx += 1
            st_rows: list[str] = []
            while idx < n:
                sln = lines[idx]
                if not sln.strip():
                    break
                st_rows.append(sln)
                idx += 1
            for row in _slice_fixed_columns(
                hdr,
                st_rows,
                ["CONTAINER ID", "NAME", "CPU %", "MEM USAGE / LIMIT", "MEM %", "NET I/O", "BLOCK I/O", "PIDS"],
            ):
                cid = row.get("CONTAINER ID", "")
                cname = row.get("NAME", "")
                cpu_val = None
                try:
                    cpu_val = round(float(row.get("CPU %", "").rstrip("%")), 2)
                except ValueError:
                    pass
                mem_pct = None
                try:
                    mem_pct = round(float(row.get("MEM %", "").rstrip("%")), 2)
                except ValueError:
                    pass
                mem_used_mb, mem_limit_mb = None, None
                if "/" in row.get("MEM USAGE / LIMIT", ""):
                    u_str, l_str = row["MEM USAGE / LIMIT"].split("/", 1)
                    mem_used_mb = _bytes_to_mb(_parse_size_bytes(u_str))
                    mem_limit_mb = _bytes_to_mb(_parse_size_bytes(l_str))

                net_rx_b, net_tx_b = None, None
                if "/" in row.get("NET I/O", ""):
                    rx_s, tx_s = row["NET I/O"].split("/", 1)
                    net_rx_b = _parse_size_bytes(rx_s)
                    net_tx_b = _parse_size_bytes(tx_s)

                blk_r_b, blk_w_b = None, None
                if "/" in row.get("BLOCK I/O", ""):
                    br_s, bw_s = row["BLOCK I/O"].split("/", 1)
                    blk_r_b = _parse_size_bytes(br_s)
                    blk_w_b = _parse_size_bytes(bw_s)

                pids_val = None
                try:
                    pids_val = int(row.get("PIDS", ""))
                except ValueError:
                    pass

                parsed_st = {
                    "cpu_percent": cpu_val,
                    "mem_usage_mb": mem_used_mb,
                    "mem_limit_mb": mem_limit_mb,
                    "mem_percent": mem_pct,
                    "net_rx_bytes_cumulative": round(net_rx_b, 1) if net_rx_b is not None else None,
                    "net_tx_bytes_cumulative": round(net_tx_b, 1) if net_tx_b is not None else None,
                    "block_read_bytes_cumulative": round(blk_r_b, 1) if blk_r_b is not None else None,
                    "block_write_bytes_cumulative": round(blk_w_b, 1) if blk_w_b is not None else None,
                    "pids": pids_val,
                }
                if cid:
                    stats_by_id[cid] = parsed_st
                if cname:
                    stats_by_name[cname] = parsed_st
            continue

        # Hostname is typically the very first single-token line before uptime
        if hostname is None and " " not in ln and not ln.startswith("/"):
            hostname = ln
        idx += 1

    # Merge ps + stats for every container cleanly
    containers: list[dict[str, Any]] = []
    for c in containers_ps:
        st = stats_by_id.get(c["container_id"]) or stats_by_name.get(c["name"]) or {}
        containers.append({**c, **st})

    primary_fs = next((fs for fs in filesystems if fs["mounted_on"] == "/"), None)
    if primary_fs is None:
        primary_fs = next(
            (fs for fs in filesystems if not fs["filesystem"].startswith(("tmpfs", "efivarfs", "overlay"))),
            None,
        )

    return {
        "hostname": hostname,
        "uptime": uptime_info,
        "memory": memory_info,
        "primary_filesystem": primary_fs,
        "filesystems": filesystems,
        "containers": containers,
    }


def execute_restricted_ssm_diagnostics_sync(
    session: Any,
    *,
    instance_id: str,
    region: str,
    timeout_seconds: float = 30.0,
    max_retries: int = 2,
) -> dict[str, Any]:
    """Execute ONLY SentinelReadOnlyDiagnostics via Boto3 SSM without falling back to AWS-RunShellScript."""
    if not instance_id or not instance_id.startswith("i-"):
        raise ValueError(f"Invalid EC2 instance_id '{instance_id}' for SentinelReadOnlyDiagnostics.")

    lock = _get_instance_lock(instance_id)
    if not lock.acquire(timeout=15.0):
        return {
            "ok": False,
            "status": "SkippedConcurrent",
            "ssm_command_id": None,
            "response_code": None,
            "execution_elapsed_ms": None,
            "raw_output": None,
            "error_message": f"SSM diagnostic collection already active for {instance_id}; prevented overlap.",
            "parsed": None,
        }

    try:
        ssm = session.client("ssm", region_name=region)
        t_start = time.perf_counter()
        cmd_id: Optional[str] = None
        last_err: Optional[str] = None

        for attempt in range(max_retries + 1):
            try:
                resp = ssm.send_command(
                    InstanceIds=[instance_id],
                    DocumentName=AUTHORIZED_SSM_DOCUMENT,
                    TimeoutSeconds=int(min(max(timeout_seconds, 15), 60)),
                    Comment="PROJECT SENTINEL restricted read-only host and Docker diagnostics",
                )
                cmd_id = resp["Command"]["CommandId"]
                break
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code", "Unknown")
                msg = sanitize_untrusted_text(str(exc), 300)
                last_err = f"{code}: {msg}"
                if code in {"ThrottlingException", "TooManyUpdates", "RequestLimitExceeded"} and attempt < max_retries:
                    time.sleep(1.5 * (2**attempt))
                    continue
                status_tag = "AccessDenied" if "AccessDenied" in code else ("Throttled" if "Throttl" in code else "Failed")
                return {
                    "ok": False,
                    "status": status_tag,
                    "ssm_command_id": cmd_id,
                    "response_code": None,
                    "execution_elapsed_ms": round((time.perf_counter() - t_start) * 1000.0, 2),
                    "raw_output": None,
                    "error_message": last_err,
                    "parsed": None,
                }
            except BotoCoreError as exc:
                last_err = sanitize_untrusted_text(str(exc), 300)
                if attempt < max_retries:
                    time.sleep(1.0 * (attempt + 1))
                    continue
                return {
                    "ok": False,
                    "status": "Error",
                    "ssm_command_id": cmd_id,
                    "response_code": None,
                    "execution_elapsed_ms": round((time.perf_counter() - t_start) * 1000.0, 2),
                    "raw_output": None,
                    "error_message": last_err,
                    "parsed": None,
                }

        if not cmd_id:
            return {
                "ok": False,
                "status": "Error",
                "ssm_command_id": None,
                "response_code": None,
                "execution_elapsed_ms": round((time.perf_counter() - t_start) * 1000.0, 2),
                "raw_output": None,
                "error_message": last_err or "SSM SendCommand returned no CommandId.",
                "parsed": None,
            }

        deadline = time.monotonic() + timeout_seconds
        terminal = {"Success", "Failed", "Cancelled", "TimedOut", "DeliveryTimedOut", "ExecutionTimedOut"}
        delay_s = 0.8
        while time.monotonic() < deadline:
            time.sleep(delay_s)
            delay_s = min(1.8, delay_s + 0.25)
            try:
                inv = ssm.get_command_invocation(CommandId=cmd_id, InstanceId=instance_id)
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code", "")
                if code == "InvocationDoesNotExist":
                    continue
                if code in {"ThrottlingException", "RequestLimitExceeded"}:
                    time.sleep(1.5)
                    continue
                return {
                    "ok": False,
                    "status": "Error",
                    "ssm_command_id": cmd_id,
                    "response_code": None,
                    "execution_elapsed_ms": round((time.perf_counter() - t_start) * 1000.0, 2),
                    "raw_output": None,
                    "error_message": f"{code}: {sanitize_untrusted_text(str(exc), 300)}",
                    "parsed": None,
                }

            st = str(inv.get("Status") or "Pending")
            if st in terminal:
                wall_ms = (time.perf_counter() - t_start) * 1000.0
                elapsed_ms = _parse_iso_elapsed_ms(inv.get("ExecutionElapsedTime"), wall_ms)
                raw_stdout_unredacted = inv.get("StandardOutputContent") or ""
                raw_out = sanitize_untrusted_text(raw_stdout_unredacted, 16000)
                raw_err = sanitize_untrusted_text(inv.get("StandardErrorContent") or "", 1000)
                code_num = inv.get("ResponseCode")
                if st == "Success" and code_num in (0, None):
                    parsed = parse_sentinel_diagnostic_output(raw_stdout_unredacted)
                    return {
                        "ok": True,
                        "status": "Success",
                        "ssm_command_id": cmd_id,
                        "response_code": int(code_num) if code_num is not None else 0,
                        "execution_elapsed_ms": elapsed_ms,
                        "raw_output": raw_out,
                        "error_message": raw_err or None,
                        "parsed": parsed,
                    }
                return {
                    "ok": False,
                    "status": st,
                    "ssm_command_id": cmd_id,
                    "response_code": int(code_num) if code_num is not None else None,
                    "execution_elapsed_ms": elapsed_ms,
                    "raw_output": raw_out or None,
                    "error_message": raw_err or inv.get("StatusDetails") or f"SSM command finished with {st}",
                    "parsed": None,
                }

        return {
            "ok": False,
            "status": "TimedOut",
            "ssm_command_id": cmd_id,
            "response_code": None,
            "execution_elapsed_ms": round((time.perf_counter() - t_start) * 1000.0, 2),
            "raw_output": None,
            "error_message": f"SSM GetCommandInvocation exceeded {timeout_seconds}s timeout.",
            "parsed": None,
        }
    finally:
        lock.release()


def build_ssm_normalized_telemetry(
    diag_result: dict[str, Any],
    *,
    instance_id: str,
    region: str,
    application_id: str,
    application_name: str,
    environment: str,
    memory_threshold_pct: float = 90.0,
    disk_threshold_pct: float = 90.0,
    cpu_threshold_pct: float = 85.0,
    prior_resources_by_ext_id: Optional[dict[str, dict[str, Any]]] = None,
) -> dict[str, Any]:
    """Convert SentinelReadOnlyDiagnostics output into host + Docker telemetry bundles, resources, and DB rows."""
    now_dt = datetime.now(timezone.utc)
    env_upper = environment.strip().upper()
    env_enum = (
        EnvironmentType(env_upper)
        if env_upper in EnvironmentType._value2member_map_
        else (EnvironmentType.SANDBOX if env_upper == "TESTING" else EnvironmentType.UNKNOWN)
    )
    unavailable_common = [
        "Container logs unavailable (SentinelReadOnlyDiagnostics read-only document)",
        "Detailed docker inspect and restart counts unavailable",
        "Application internal dependency config unavailable via SSM",
    ]

    if not diag_result.get("ok") or not diag_result.get("parsed"):
        # Failed telemetry collection MUST NOT report zero resource utilization!
        err_msg = diag_result.get("error_message") or "SSM telemetry collection failed"
        host_tel = NormalizedTelemetry(
            telemetry_id=f"tel-ssm-err-{uuid.uuid4().hex[:10]}",
            service_id=application_id,
            service_name=application_name,
            resource_id=instance_id,
            resource_type=ResourceType.EC2_INSTANCE,
            provider=InfrastructureProvider.AWS,
            environment=env_enum,
            resource_status=ResourceStatus.UNKNOWN,
            resource_status_evidence_id=f"ev-ssm-st-{uuid.uuid4().hex[:6]}",
            metrics=[
                MetricObservation(
                    evidence_id=f"ev-ssm-mem-missing-{uuid.uuid4().hex[:6]}",
                    name="memory_utilization_percent",
                    value=None,
                    unit="percent",
                    availability=MetricAvailability.MISSING,
                ),
                MetricObservation(
                    evidence_id=f"ev-ssm-disk-missing-{uuid.uuid4().hex[:6]}",
                    name="disk_utilization_percent",
                    value=None,
                    unit="percent",
                    availability=MetricAvailability.MISSING,
                ),
            ],
            health_checks=[
                HealthCheckObservation(
                    evidence_id=f"ev-ssm-conn-{uuid.uuid4().hex[:6]}",
                    name="ssm-connectivity",
                    status=HealthCheckStatus.UNKNOWN,
                    message=f"SSM diagnostic collection unsuccessful ({diag_result.get('status')}): {err_msg}",
                )
            ],
            unavailable_signals=[f"SSM diagnostic failed: {err_msg}"] + unavailable_common,
            simulated=False,
        )
        return {
            "ok": False,
            "host_telemetry": host_tel,
            "container_telemetries": [],
            "discovered_resources": [],
            "db_records": [
                {
                    "application_id": application_id,
                    "resource_id": instance_id,
                    "evidence_id": host_tel.health_checks[0].evidence_id,
                    "observation_type": "HEALTH_CHECK",
                    "metric_name": "ssm_connectivity_status",
                    "numeric_value": 0.0,
                    "unit": "status",
                    "availability": MetricAvailability.MISSING.value,
                    "freshness_status": "UNAVAILABLE",
                    "source": "AWS_SSM",
                    "environment": env_upper,
                    "simulated": False,
                    "observed_at": now_dt,
                    "payload": {
                        "status": diag_result.get("status"),
                        "ssm_command_id": diag_result.get("ssm_command_id"),
                        "error_message": err_msg,
                    },
                }
            ],
            "parsed_summary": {"error": err_msg, "status": diag_result.get("status")},
        }

    parsed = diag_result["parsed"]
    cmd_id = diag_result.get("ssm_command_id")
    elapsed_ms = diag_result.get("execution_elapsed_ms")
    hostname = parsed.get("hostname") or instance_id
    up = parsed.get("uptime") or {}
    mem = parsed.get("memory") or {}
    pfs = parsed.get("primary_filesystem") or {}
    containers = parsed.get("containers") or []

    host_metrics: list[MetricObservation] = []

    def _add_host_metric(name: str, val: Optional[float], unit: str, threshold: Optional[float] = None, extra_missing: bool = False) -> None:
        if val is None:
            if extra_missing:
                host_metrics.append(
                    MetricObservation(
                        evidence_id=f"ev-ssm-{name[:12]}-miss-{uuid.uuid4().hex[:5]}",
                        name=name,
                        value=None,
                        unit=unit,
                        availability=MetricAvailability.MISSING,
                        timestamp=now_dt,
                    )
                )
            return
        host_metrics.append(
            MetricObservation(
                evidence_id=f"ev-ssm-{name[:12]}-{uuid.uuid4().hex[:6]}",
                name=name,
                value=round(float(val), 2),
                unit=unit,
                threshold=threshold,
                timestamp=now_dt,
            )
        )

    _add_host_metric("memory_utilization_percent", mem.get("mem_utilization_percent"), "percent", memory_threshold_pct, extra_missing=True)
    _add_host_metric("host_memory_total_mb", mem.get("mem_total_mb"), "MB")
    _add_host_metric("host_memory_used_mb", mem.get("mem_used_mb"), "MB")
    _add_host_metric("host_memory_free_mb", mem.get("mem_free_mb"), "MB")
    _add_host_metric("host_memory_available_mb", mem.get("mem_available_mb"), "MB")
    _add_host_metric("swap_used_mb", mem.get("swap_used_mb"), "MB")
    _add_host_metric("disk_utilization_percent", pfs.get("use_percent"), "percent", disk_threshold_pct, extra_missing=True)
    _add_host_metric("disk_total_gb", pfs.get("size_gb"), "GB")
    _add_host_metric("disk_available_gb", pfs.get("avail_gb"), "GB")
    _add_host_metric("load_average_1m", up.get("load_avg_1m"), "load")
    _add_host_metric("load_average_5m", up.get("load_avg_5m"), "load")
    _add_host_metric("load_average_15m", up.get("load_avg_15m"), "load")
    _add_host_metric("host_uptime_seconds", float(up["uptime_seconds"]) if up.get("uptime_seconds") is not None else None, "seconds")
    _add_host_metric("ssm_diagnostic_duration_ms", elapsed_ms, "ms")
    _add_host_metric("ssm_connectivity_status", 1.0, "status")

    host_mem_pct = mem.get("mem_utilization_percent")
    host_disk_pct = pfs.get("use_percent")
    host_res_status = ResourceStatus.RUNNING
    if (host_disk_pct is not None and host_disk_pct >= disk_threshold_pct) or (
        host_mem_pct is not None and host_mem_pct >= memory_threshold_pct
    ):
        host_res_status = ResourceStatus.DEGRADED

    host_tel = NormalizedTelemetry(
        telemetry_id=f"tel-ssm-host-{uuid.uuid4().hex[:10]}",
        service_id=application_id,
        service_name=application_name,
        resource_id=instance_id,
        resource_type=ResourceType.EC2_INSTANCE,
        provider=InfrastructureProvider.AWS,
        environment=env_enum,
        resource_status=host_res_status,
        resource_status_evidence_id=f"ev-ssm-host-{uuid.uuid4().hex[:6]}",
        metrics=host_metrics,
        health_checks=[
            HealthCheckObservation(
                evidence_id=f"ev-ssm-hc-{uuid.uuid4().hex[:6]}",
                name="ssm-connectivity",
                status=HealthCheckStatus.PASS,
                latency_ms=elapsed_ms,
                message=(
                    f"SSM {AUTHORIZED_SSM_DOCUMENT} succeeded ({cmd_id}) on {hostname}: "
                    f"Mem={mem.get('mem_used_mb')}/{mem.get('mem_total_mb')}MB ({host_mem_pct}%), "
                    f"Disk={pfs.get('used_raw')}/{pfs.get('size_raw')} ({host_disk_pct}%)"
                ),
            )
        ],
        unavailable_signals=unavailable_common,
        simulated=False,
    )

    db_records: list[dict[str, Any]] = []
    for m in host_tel.metrics:
        db_records.append(
            {
                "application_id": application_id,
                "resource_id": instance_id,
                "evidence_id": m.evidence_id,
                "observation_type": "METRIC",
                "metric_name": m.name,
                "numeric_value": m.value,
                "unit": m.unit,
                "availability": m.availability.value,
                "freshness_status": "FRESH" if m.availability == MetricAvailability.PRESENT else "UNAVAILABLE",
                "source": "AWS_SSM",
                "environment": env_upper,
                "simulated": False,
                "observed_at": now_dt,
                "payload": {
                    **m.model_dump(mode="json"),
                    "telemetry_source": "AWS_SSM",
                    "ssm_command_id": cmd_id,
                    "hostname": hostname,
                },
            }
        )
    db_records.append(
        {
            "application_id": application_id,
            "resource_id": instance_id,
            "evidence_id": host_tel.health_checks[0].evidence_id,
            "observation_type": "HEALTH_CHECK",
            "metric_name": "ssm_connectivity",
            "numeric_value": 1.0,
            "unit": "status",
            "availability": MetricAvailability.PRESENT.value,
            "freshness_status": "FRESH",
            "source": "AWS_SSM",
            "environment": env_upper,
            "simulated": False,
            "observed_at": now_dt,
            "payload": {
                **host_tel.health_checks[0].model_dump(mode="json"),
                "ssm_command_id": cmd_id,
                "hostname": hostname,
                "uptime_text": up.get("uptime_text"),
                "filesystems": parsed.get("filesystems") or [],
            },
        }
    )

    prior_map = prior_resources_by_ext_id or {}
    container_telemetries: list[NormalizedTelemetry] = []
    discovered_resources: list[dict[str, Any]] = []

    for c in containers:
        cname = c.get("name") or c.get("container_id")
        if not cname:
            continue
        cls = classify_docker_container(c, prior_map.get(cname))
        c_metrics: list[MetricObservation] = []

        def _add_ctr_metric(name: str, val: Optional[float], unit: str, threshold: Optional[float] = None, cumulative: bool = False) -> None:
            if val is None:
                return
            obs = MetricObservation(
                evidence_id=f"ev-ctr-{name[:10]}-{uuid.uuid4().hex[:6]}",
                name=name,
                value=round(float(val), 2),
                unit=unit,
                threshold=threshold,
                timestamp=now_dt,
            )
            c_metrics.append(obs)
            db_records.append(
                {
                    "application_id": application_id,
                    "resource_id": cname,
                    "evidence_id": obs.evidence_id,
                    "observation_type": "METRIC",
                    "metric_name": obs.name,
                    "numeric_value": obs.value,
                    "unit": obs.unit,
                    "availability": MetricAvailability.PRESENT.value,
                    "freshness_status": "FRESH",
                    "source": "DOCKER_SSM",
                    "environment": env_upper,
                    "simulated": False,
                    "observed_at": now_dt,
                    "payload": {
                        **obs.model_dump(mode="json"),
                        "telemetry_source": "DOCKER_SSM",
                        "ssm_command_id": cmd_id,
                        "container_id": c.get("container_id"),
                        "cumulative": cumulative,
                    },
                }
            )

        _add_ctr_metric("container_cpu_percent", c.get("cpu_percent"), "percent", cpu_threshold_pct)
        _add_ctr_metric("container_memory_utilization_percent", c.get("mem_percent"), "percent")
        _add_ctr_metric("container_memory_usage_mb", c.get("mem_usage_mb"), "MB")
        _add_ctr_metric("container_memory_limit_mb", c.get("mem_limit_mb"), "MB")
        _add_ctr_metric("container_net_rx_bytes_cumulative", c.get("net_rx_bytes_cumulative"), "bytes_cumulative", cumulative=True)
        _add_ctr_metric("container_net_tx_bytes_cumulative", c.get("net_tx_bytes_cumulative"), "bytes_cumulative", cumulative=True)
        _add_ctr_metric("container_block_read_bytes_cumulative", c.get("block_read_bytes_cumulative"), "bytes_cumulative", cumulative=True)
        _add_ctr_metric("container_block_write_bytes_cumulative", c.get("block_write_bytes_cumulative"), "bytes_cumulative", cumulative=True)
        _add_ctr_metric("container_pids_count", float(c["pids"]) if c.get("pids") is not None else None, "count")
        _add_ctr_metric(
            "container_running_state",
            1.0 if (str(c.get("state") or "").lower() == "running" and not cls["is_anomaly"]) else 0.0,
            "state",
        )
        if c.get("exit_code") is not None:
            _add_ctr_metric("container_exit_code", float(c["exit_code"]), "code")

        c_status_enum = ResourceStatus(cls["resource_status"])
        hc_stat = (
            HealthCheckStatus.PASS
            if not cls["is_anomaly"]
            else (HealthCheckStatus.DEGRADED if c_status_enum == ResourceStatus.DEGRADED else HealthCheckStatus.FAIL)
        )
        hc_obs = HealthCheckObservation(
            evidence_id=f"ev-ctr-hc-{uuid.uuid4().hex[:6]}",
            name="docker-container-state",
            status=hc_stat,
            message=f"{cname} ({c.get('image')}): {cls['display_state']} [{c.get('raw_status')}]",
        )
        c_tel = NormalizedTelemetry(
            telemetry_id=f"tel-ctr-{uuid.uuid4().hex[:10]}",
            service_id=application_id,
            service_name=application_name,
            resource_id=cname,
            resource_type=ResourceType.DOCKER_CONTAINER,
            provider=InfrastructureProvider.DOCKER,
            environment=env_enum,
            resource_status=c_status_enum,
            resource_status_evidence_id=f"ev-ctr-st-{uuid.uuid4().hex[:6]}",
            metrics=c_metrics,
            health_checks=[hc_obs],
            unavailable_signals=unavailable_common,
            simulated=False,
        )
        container_telemetries.append(c_tel)
        db_records.append(
            {
                "application_id": application_id,
                "resource_id": cname,
                "evidence_id": hc_obs.evidence_id,
                "observation_type": "HEALTH_CHECK",
                "metric_name": "docker_container_health",
                "numeric_value": 1.0 if not cls["is_anomaly"] else 0.0,
                "unit": "status",
                "availability": MetricAvailability.PRESENT.value,
                "freshness_status": "FRESH",
                "source": "DOCKER_SSM",
                "environment": env_upper,
                "simulated": False,
                "observed_at": now_dt,
                "payload": {
                    **hc_obs.model_dump(mode="json"),
                    "telemetry_source": "DOCKER_SSM",
                    "ssm_command_id": cmd_id,
                    "lifecycle_kind": cls["lifecycle_kind"],
                },
            }
        )

        discovered_resources.append(
            {
                "external_resource_id": cname,
                "name": cname,
                "resource_type": ResourceType.DOCKER_CONTAINER.value,
                "provider": InfrastructureProvider.DOCKER.value,
                "region": region,
                "environment": env_upper,
                "health_status": cls["resource_status"],
                "monitoring_status": cls["monitoring_status"],
                "permissions_verified": True,
                "metadata": {
                    "container_id": c.get("container_id"),
                    "image": c.get("image"),
                    "image_name": c.get("image_name"),
                    "image_version": c.get("image_version"),
                    "state": c.get("state"),
                    "container_health": c.get("health_status"),
                    "exit_code": c.get("exit_code"),
                    "uptime_text": c.get("uptime_text"),
                    "ports": c.get("ports") or [],
                    "cpu_percent": c.get("cpu_percent"),
                    "mem_usage_mb": c.get("mem_usage_mb"),
                    "mem_limit_mb": c.get("mem_limit_mb"),
                    "mem_percent": c.get("mem_percent"),
                    "net_rx_bytes_cumulative": c.get("net_rx_bytes_cumulative"),
                    "net_tx_bytes_cumulative": c.get("net_tx_bytes_cumulative"),
                    "block_read_bytes_cumulative": c.get("block_read_bytes_cumulative"),
                    "block_write_bytes_cumulative": c.get("block_write_bytes_cumulative"),
                    "pids": c.get("pids"),
                    "lifecycle_kind": cls["lifecycle_kind"],
                    "display_state": cls["display_state"],
                    "ec2_instance_id": instance_id,
                    "ssm_command_id": cmd_id,
                    "last_observed_at": now_dt.isoformat(),
                },
            }
        )

    return {
        "ok": True,
        "host_telemetry": host_tel,
        "container_telemetries": container_telemetries,
        "discovered_resources": discovered_resources,
        "db_records": db_records,
        "parsed_summary": {
            "hostname": hostname,
            "uptime": up,
            "memory": mem,
            "primary_filesystem": pfs,
            "containers_count": len(containers),
            "containers": [
                {
                    "name": d["name"],
                    "state": d["metadata"]["state"],
                    "health": d["metadata"]["container_health"],
                    "lifecycle_kind": d["metadata"]["lifecycle_kind"],
                    "cpu_percent": d["metadata"]["cpu_percent"],
                    "mem_percent": d["metadata"]["mem_percent"],
                }
                for d in discovered_resources
            ],
        },
    }
