"""Environment-based configuration for PROJECT SENTINEL."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from dotenv import load_dotenv

# Load workspace .env if present without overriding already-set shell environment variables.
_ENV_PATH = Path(__file__).resolve().parents[1] / ".env"
load_dotenv(_ENV_PATH, override=False)

VALID_REASONING_EFFORTS = frozenset(
    {"none", "minimal", "low", "medium", "high", "xhigh", "max"}
)


@dataclass(frozen=True)
class ThresholdConfig:
    """Configurable deterministic detection and severity thresholds."""

    cpu_high_percent: float = 85.0
    cpu_critical_percent: float = 95.0
    disk_critical_percent: float = 90.0
    db_connection_utilization_critical_percent: float = 90.0
    queue_backlog_count_threshold: int = 1000
    http_latency_degraded_ms: float = 2000.0
    memory_high_percent: float = 90.0


@dataclass(frozen=True)
class PolicyLimitsConfig:
    """Deterministic safety limits for automated vs approval-gated actions."""

    default_max_retries: int = 2
    default_cooldown_seconds: int = 300
    max_auto_scale_step: int = 2
    allow_auto_restart_in_non_prod: bool = True
    allow_auto_restart_in_prod_non_critical: bool = True


@dataclass(frozen=True)
class AgentInferenceConfig:
    """Per-agent model and reasoning-effort settings for Adaption inference."""

    detector_model: Optional[str] = "qwen3.8-27b"
    hypothesis_model: Optional[str] = "qwen3.8-27b"
    validator_model: Optional[str] = "qwen3.8-27b"
    planner_model: Optional[str] = "qwen3.8-27b"
    detector_reasoning_effort: str = "none"
    hypothesis_reasoning_effort: str = "none"
    validator_reasoning_effort: str = "none"
    planner_reasoning_effort: str = "none"
    use_chat_completions: bool = True
    enforce_json_object_format: bool = True

    def model_for(self, agent_name: str, default_model: str) -> str:
        mapping = {
            "detector_agent": self.detector_model,
            "hypothesis_agent": self.hypothesis_model,
            "validator_agent": self.validator_model,
            "planner_agent": self.planner_model,
        }
        return mapping.get(agent_name) or default_model

    def reasoning_effort_for(self, agent_name: str) -> Optional[str]:
        mapping = {
            "detector_agent": self.detector_reasoning_effort,
            "hypothesis_agent": self.hypothesis_reasoning_effort,
            "validator_agent": self.validator_reasoning_effort,
            "planner_agent": self.planner_reasoning_effort,
        }
        val = mapping.get(agent_name)
        if val and val in VALID_REASONING_EFFORTS:
            return val
        return None


@dataclass(frozen=True)
class SentinelSettings:
    """Central configuration loaded from environment variables."""

    app_name: str = "PROJECT SENTINEL Core Intelligence Engine"
    app_version: str = "0.2.0"
    inference_mode: str = "mock"
    adaption_model: str = "qwen3.5-397b"
    request_timeout_seconds: float = 90.0
    max_retries: int = 2
    log_level: str = "INFO"
    aws_client_profile: str = "sentinel-client"
    aws_client_region: str = "ap-south-1"
    thresholds: ThresholdConfig = field(default_factory=ThresholdConfig)
    policy_limits: PolicyLimitsConfig = field(default_factory=PolicyLimitsConfig)
    agent_inference: AgentInferenceConfig = field(default_factory=AgentInferenceConfig)

    @property
    def adaption_api_key_present(self) -> bool:
        """Check whether ADAPTION_API_KEY is configured without exposing its value."""
        val = os.getenv("ADAPTION_API_KEY", "").strip()
        return bool(val) and val != "your-adaption-api-key-placeholder"


def _float_env(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _int_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _str_opt_env(name: str) -> Optional[str]:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return None
    return raw.strip()


def _effort_env(name: str, default: str) -> str:
    raw = os.getenv(name, default).strip().lower()
    return raw if raw in VALID_REASONING_EFFORTS else default


def load_settings() -> SentinelSettings:
    """Load SentinelSettings from current environment variables."""
    mode = os.getenv("SENTINEL_INFERENCE_MODE", "mock").strip().lower()
    if mode not in {"mock", "live"}:
        mode = "mock"

    thresholds = ThresholdConfig(
        cpu_high_percent=_float_env("SENTINEL_CPU_HIGH_THRESHOLD", 85.0),
        cpu_critical_percent=_float_env("SENTINEL_CPU_CRITICAL_THRESHOLD", 95.0),
        disk_critical_percent=_float_env("SENTINEL_DISK_CRITICAL_THRESHOLD", 90.0),
        db_connection_utilization_critical_percent=_float_env(
            "SENTINEL_DB_CONN_CRITICAL_THRESHOLD", 90.0
        ),
        queue_backlog_count_threshold=_int_env("SENTINEL_QUEUE_BACKLOG_THRESHOLD", 1000),
        http_latency_degraded_ms=_float_env("SENTINEL_HTTP_LATENCY_DEGRADED_MS", 2000.0),
    )

    agent_inference = AgentInferenceConfig(
        detector_model=_str_opt_env("SENTINEL_DETECTOR_MODEL") or "qwen3.8-27b",
        hypothesis_model=_str_opt_env("SENTINEL_HYPOTHESIS_MODEL") or "qwen3.8-27b",
        validator_model=_str_opt_env("SENTINEL_VALIDATOR_MODEL") or "qwen3.8-27b",
        planner_model=_str_opt_env("SENTINEL_PLANNER_MODEL") or "qwen3.8-27b",
        detector_reasoning_effort=_effort_env("SENTINEL_DETECTOR_REASONING_EFFORT", "none"),
        hypothesis_reasoning_effort=_effort_env("SENTINEL_HYPOTHESIS_REASONING_EFFORT", "none"),
        validator_reasoning_effort=_effort_env("SENTINEL_VALIDATOR_REASONING_EFFORT", "none"),
        planner_reasoning_effort=_effort_env("SENTINEL_PLANNER_REASONING_EFFORT", "none"),
        use_chat_completions=_bool_env("SENTINEL_USE_CHAT_COMPLETIONS", True),
        enforce_json_object_format=_bool_env("SENTINEL_ENFORCE_JSON_OBJECT", True),
    )

    return SentinelSettings(
        inference_mode=mode,
        adaption_model=os.getenv("SENTINEL_ADAPTION_MODEL", "qwen3.5-397b").strip()
        or "qwen3.5-397b",
        request_timeout_seconds=_float_env("SENTINEL_REQUEST_TIMEOUT_SECONDS", 90.0),
        max_retries=_int_env("SENTINEL_MAX_RETRIES", 2),
        log_level=os.getenv("SENTINEL_LOG_LEVEL", "INFO").strip().upper() or "INFO",
        aws_client_profile=os.getenv("SENTINEL_AWS_PROFILE", "sentinel-client").strip() or "sentinel-client",
        aws_client_region=os.getenv("SENTINEL_AWS_REGION", "ap-south-1").strip() or "ap-south-1",
        thresholds=thresholds,
        agent_inference=agent_inference,
    )
