"""Benchmark candidate Adaption hosted models for speed, JSON validity, and accuracy."""

from __future__ import annotations

import asyncio
import json
import sys
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from sentinel.agents.detector import DetectorAgent
from sentinel.config import AgentInferenceConfig, SentinelSettings, load_settings
from sentinel.graph.knowledge_graph import KnowledgeGraph
from sentinel.providers.adaption_provider import AdaptionProvider
from sentinel.scenarios.catalog import DEMO_SCENARIOS

CANDIDATES = [
    ("glm-5.3-flash", "low"),
    ("deepseek-v4-flash", "low"),
    ("qwen3.8-27b", "low"),
    ("gemma-4-26b-a4b-it", "low"),
    ("gemma-4-31b-it", "low"),
    ("qwen3.5-397b", "low"),
]


async def benchmark_detector() -> None:
    base_settings = load_settings()
    test_scenarios = ["healthy", "ecs_cpu_overload", "database_connection_exhaustion"]
    results = []

    print(f"Benchmarking {len(CANDIDATES)} Adaption models on DetectorAgent...\n", flush=True)
    for model_id, effort in CANDIDATES:
        cfg = AgentInferenceConfig(
            detector_model=model_id,
            detector_reasoning_effort=effort,
            use_chat_completions=True,
            enforce_json_object_format=True,
        )
        s = SentinelSettings(
            inference_mode="live",
            adaption_model=model_id,
            request_timeout_seconds=45.0,
            max_retries=0,
            thresholds=base_settings.thresholds,
            policy_limits=base_settings.policy_limits,
            agent_inference=cfg,
        )
        provider = AdaptionProvider(settings=s)
        agent = DetectorAgent(provider, s.thresholds)

        latencies = []
        tokens_list = []
        passes = 0
        errors = []
        for sid in test_scenarios:
            sc = DEMO_SCENARIOS[sid]
            graph = KnowledgeGraph.from_telemetry(sc.telemetry).get_impacted_subgraph(
                sc.telemetry.service_id
            )
            t0 = time.perf_counter()
            try:
                out = await agent.run(sc.telemetry, graph)
                dt = (time.perf_counter() - t0) * 1000.0
                latencies.append(dt)
                tok = out.inference_response.token_usage.total_tokens if out.inference_response.token_usage else 0
                tokens_list.append(tok or 0)
                ok = (
                    out.output.incident_detected == sc.expected_incident_detected
                    and out.output.incident_type == sc.expected_incident_type
                )
                if ok:
                    passes += 1
                else:
                    errors.append(f"{sid}: got {out.output.incident_type.value}")
            except Exception as exc:
                dt = (time.perf_counter() - t0) * 1000.0
                latencies.append(dt)
                errors.append(f"{sid}: {type(exc).__name__}: {str(exc)[:100]}")

        avg_ms = sum(latencies) / len(latencies)
        avg_tok = sum(tokens_list) / len(tokens_list) if tokens_list else 0
        row = {
            "model": model_id,
            "effort": effort,
            "passed": f"{passes}/{len(test_scenarios)}",
            "avg_ms": round(avg_ms, 1),
            "avg_tokens": round(avg_tok, 1),
            "errors": errors,
        }
        results.append(row)
        print(
            f"{model_id:24s} | pass={row['passed']} | avg_ms={row['avg_ms']:8.1f} | avg_tok={row['avg_tokens']:7.1f} | errors={errors}",
            flush=True,
        )

    out_path = ROOT_DIR / "eval_reports" / "model_benchmark.json"
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"\nSaved benchmark to {out_path}", flush=True)


if __name__ == "__main__":
    asyncio.run(benchmark_detector())
