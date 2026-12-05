r"""Sanitized live diagnostic script for Adaption SDK vs SENTINEL DetectorAgent.

Run in an authenticated PowerShell terminal where ADAPTION_API_KEY is set:
    .\.venv\Scripts\python.exe scripts/debug_adaption_live.py

Never prints API keys, headers, credentials, or hidden model reasoning text.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from adaption import Adaption, AsyncAdaption

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from sentinel.agents.detector import evaluate_deterministic_detection_rules
from sentinel.config import ThresholdConfig
from sentinel.graph.knowledge_graph import KnowledgeGraph
from sentinel.scenarios.catalog import DEMO_SCENARIOS
from sentinel.schemas.agents import DetectorOutput


def _format_usage(usage: Any) -> dict[str, Any]:
    if usage is None:
        return {"available": False, "note": "usage metadata is None (unavailable)"}
    return {
        "available": True,
        "input_tokens": getattr(usage, "input_tokens", None),
        "output_tokens": getattr(usage, "output_tokens", None),
        "total_tokens": getattr(usage, "total_tokens", None),
        "cost": getattr(usage, "cost", None),
    }


def _summarize_response(label: str, resp: Any, duration_ms: float) -> None:
    output_items = getattr(resp, "output", None) or []
    item_types = [getattr(item, "type", "unknown") for item in output_items]
    content_types: list[str] = []
    for item in output_items:
        parts = getattr(item, "content", None) or []
        for part in parts:
            content_types.append(getattr(part, "type", "unknown"))

    output_text = getattr(resp, "output_text", None)
    text_len = len(output_text) if isinstance(output_text, str) else 0
    incomplete = getattr(resp, "incomplete_details", None)
    incomplete_reason = getattr(incomplete, "reason", None) if incomplete else None
    err = getattr(resp, "error", None)
    err_info = (
        {"code": getattr(err, "code", None), "message": getattr(err, "message", None)}
        if err is not None
        else None
    )

    print(f"\n--- Diagnostic {label} ---")
    print(f"model:              {getattr(resp, 'model', None)}")
    print(f"response_type:      {type(resp).__name__}")
    print(f"status:             {getattr(resp, 'status', None)}")
    print(f"output_item_types:  {item_types}")
    print(f"content_part_types: {content_types}")
    print(f"output_text_len:    {text_len}")
    print(f"incomplete_reason:  {incomplete_reason}")
    print(f"error:              {err_info}")
    print(f"usage:              {_format_usage(getattr(resp, 'usage', None))}")
    print(f"duration_ms:        {duration_ms:.2f}")
    if text_len > 0:
        preview = output_text.strip().replace("\n", " ")[:180]
        print(f"output_preview:     {preview}")


def _build_legacy_detector_request() -> tuple[str, str]:
    """Reproduces the original heavy DetectorAgent payload that hit empty output_text."""
    scenario = DEMO_SCENARIOS["ec2_high_cpu"]
    telemetry = scenario.telemetry
    det = evaluate_deterministic_detection_rules(telemetry, ThresholdConfig())
    graph = KnowledgeGraph.from_telemetry(telemetry).get_impacted_subgraph(telemetry.service_id)
    schema_json = json.dumps(DetectorOutput.model_json_schema(), indent=2)
    instructions = (
        "You are Agent 1 (Detector Agent) of PROJECT SENTINEL.\n"
        "Return ONLY valid JSON conforming strictly to this schema:\n"
        f"{schema_json}"
    )
    payload = json.dumps(
        {
            "telemetry": telemetry.model_dump(mode="json"),
            "evidence_index": telemetry.collect_evidence_index(),
            "deterministic_rules": {
                "incident_detected": det.incident_detected,
                "suggested_incident_type": det.suggested_incident_type.value,
                "preliminary_severity": det.preliminary_severity.value,
                "abnormal_conditions": det.abnormal_conditions,
                "triggered_evidence_ids": det.triggered_evidence_ids,
                "healthy_signals": det.healthy_signals,
            },
            "dependency_context": graph,
        },
        default=str,
    )
    return instructions, payload


def _build_repaired_detector_request() -> tuple[str, str]:
    """Compact, non-duplicated DetectorAgent request without artificial token cap."""
    scenario = DEMO_SCENARIOS["ec2_high_cpu"]
    telemetry = scenario.telemetry
    det = evaluate_deterministic_detection_rules(telemetry, ThresholdConfig())
    graph = KnowledgeGraph.from_telemetry(telemetry).get_impacted_subgraph(telemetry.service_id)
    instructions = """You are Agent 1 (Detector Agent) of PROJECT SENTINEL.
Return ONLY valid JSON (no markdown fences) with exact keys:
{
  "service_id": "string",
  "service_name": "string",
  "incident_detected": true,
  "incident_type": "EC2_HIGH_CPU|EC2_UNHEALTHY_INSTANCE|DOCKER_CONTAINER_STOPPED|KUBERNETES_POD_CRASH|ECS_CPU_OVERLOAD|DATABASE_CONNECTION_EXHAUSTION|HTTP_SERVICE_UNAVAILABLE|DISK_USAGE_CRITICAL|BACKGROUND_WORKER_STOPPED|QUEUE_BACKLOG|BAD_DEPLOYMENT|UNKNOWN_INCIDENT|HEALTHY",
  "preliminary_severity": "NONE|LOW|MEDIUM|HIGH|CRITICAL|UNKNOWN",
  "affected_services": ["string"],
  "affected_resources": ["string"],
  "abnormal_conditions": ["string"],
  "supporting_evidence_ids": ["exact evidence_id from evidence_index"],
  "missing_signals": ["string"],
  "detection_summary": "string"
}"""
    payload = json.dumps(
        {
            "service_id": telemetry.service_id,
            "service_name": telemetry.service_name,
            "resource_id": telemetry.resource_id,
            "resource_type": telemetry.resource_type.value,
            "provider": telemetry.provider.value,
            "environment": telemetry.environment.value,
            "resource_status": telemetry.resource_status.value,
            "unavailable_signals": telemetry.unavailable_signals,
            "evidence_index": telemetry.collect_evidence_index(),
            "deterministic_rules": {
                "incident_detected": det.incident_detected,
                "suggested_incident_type": det.suggested_incident_type.value,
                "preliminary_severity": det.preliminary_severity.value,
                "abnormal_conditions": det.abnormal_conditions,
                "triggered_evidence_ids": det.triggered_evidence_ids,
            },
            "dependency_context": graph,
        }
    )
    return instructions, payload


async def main() -> int:
    if not os.getenv("ADAPTION_API_KEY", "").strip():
        print("ERROR: ADAPTION_API_KEY is not set in this shell session.")
        print("Run this script from your authenticated PowerShell terminal.")
        return 1

    model = os.getenv("SENTINEL_ADAPTION_MODEL", "qwen3.5-397b").strip() or "qwen3.5-397b"
    print(f"Running sanitized Adaption live diagnostics (model={model})...")

    # Test A: Minimal synchronous Adaption() call (matches verified test_structured.py pattern)
    sync_client = Adaption()
    t0 = time.perf_counter()
    try:
        resp_a = sync_client.responses.create(
            model=model,
            instructions='Return ONLY valid JSON: {"status": "ok", "engine": "sentinel"}',
            input="Respond with the JSON status check.",
        )
        _summarize_response("A: Sync Adaption() minimal", resp_a, (time.perf_counter() - t0) * 1000.0)
    except Exception as exc:
        print(f"\n--- Diagnostic A: Sync Adaption() minimal FAILED: {type(exc).__name__}: {exc}")

    # Test B: Equivalent AsyncAdaption() call
    async_client = AsyncAdaption()
    t0 = time.perf_counter()
    try:
        resp_b = await async_client.responses.create(
            model=model,
            instructions='Return ONLY valid JSON: {"status": "ok", "engine": "sentinel"}',
            input="Respond with the JSON status check.",
        )
        _summarize_response("B: AsyncAdaption() minimal", resp_b, (time.perf_counter() - t0) * 1000.0)
    except Exception as exc:
        print(f"\n--- Diagnostic B: AsyncAdaption() minimal FAILED: {type(exc).__name__}: {exc}")

    # Test C: Previous Detector configuration (max_output_tokens=2048, temperature=0.05, store=False, heavy prompt)
    legacy_inst, legacy_input = _build_legacy_detector_request()
    print(f"\n[Info] Legacy Detector prompt chars: instructions={len(legacy_inst)}, input={len(legacy_input)}")
    t0 = time.perf_counter()
    try:
        resp_c = await async_client.responses.create(
            model=model,
            instructions=legacy_inst,
            input=legacy_input,
            max_output_tokens=2048,
            temperature=0.05,
            store=False,
            timeout=45.0,
        )
        _summarize_response("C: Previous Detector config (cap=2048)", resp_c, (time.perf_counter() - t0) * 1000.0)
    except Exception as exc:
        print(f"\n--- Diagnostic C FAILED: {type(exc).__name__}: {exc}")

    # Test D: Corrected Detector request (compact prompt, no 2048 output token cap, 90s timeout)
    rep_inst, rep_input = _build_repaired_detector_request()
    print(f"\n[Info] Repaired Detector prompt chars: instructions={len(rep_inst)}, input={len(rep_input)}")
    t0 = time.perf_counter()
    try:
        resp_d = await asyncio.to_thread(
            sync_client.responses.create,
            model=model,
            instructions=rep_inst,
            input=rep_input,
            timeout=90.0,
        )
        _summarize_response("D: Repaired Detector via sync+to_thread (no 2048 cap)", resp_d, (time.perf_counter() - t0) * 1000.0)
        if getattr(resp_d, "output_text", "").strip():
            parsed = DetectorOutput.model_validate_json(resp_d.output_text.strip())
            print(f"D Pydantic validation: PASS (incident_type={parsed.incident_type.value})")
    except Exception as exc:
        print(f"\n--- Diagnostic D FAILED: {type(exc).__name__}: {exc}")

    await async_client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
