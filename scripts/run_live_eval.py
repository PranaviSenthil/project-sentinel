r"""Live Adaption Labs multi-agent evaluation runner for PROJECT SENTINEL.

Run from an authenticated PowerShell session where ADAPTION_API_KEY is configured:
    .\.venv\Scripts\python.exe scripts/run_live_eval.py
    .\.venv\Scripts\python.exe scripts/run_live_eval.py --scenarios docker_container_stopped
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any, Optional

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from sentinel.config import load_settings
from sentinel.orchestration.orchestrator import IncidentOrchestrator
from sentinel.providers.adaption_labs_future import EvaluationSampleRecord
from sentinel.providers.adaption_provider import AdaptionProvider
from sentinel.providers.base import ProviderAuthenticationError
from sentinel.repositories.memory import InMemoryIncidentRepository
from sentinel.scenarios.catalog import DEMO_SCENARIOS, DemoScenario
from sentinel.schemas.incident import IncidentAnalysisResult


def classify_failure(
    result: IncidentAnalysisResult,
    scenario: DemoScenario,
) -> tuple[bool, str, list[str]]:
    """Classify pass/fail and assign a granular failure category."""
    notes: list[str] = []
    actual_val = (
        result.validator_output.validation_status.value
        if result.validator_output
        else None
    )
    actual_policy = (
        result.risk_policy.overall_decision.value if result.risk_policy else None
    )
    expected_vals = {v.value for v in scenario.expected_validation_statuses}
    expected_policies = {p.value for p in scenario.expected_policy_decisions}

    if result.pipeline_status not in {"COMPLETED", "COMPLETED_HEALTHY"}:
        err_text = " | ".join(result.errors)
        notes.append(f"Pipeline status={result.pipeline_status}; errors={result.errors}")
        err_lower = err_text.lower()
        if "authentication failed" in err_lower or "api_key" in err_lower:
            return False, "AUTHENTICATION_FAILURE", notes
        if "failed schema validation" in err_lower or "invalid json" in err_lower:
            return False, "SCHEMA_VALIDATION_FAILURE", notes
        if (
            "empty output" in err_lower
            or "incomplete" in err_lower
            or "refused" in err_lower
        ):
            return False, "EMPTY_OR_INCOMPLETE_RESPONSE", notes
        return False, "PROVIDER_FAILURE", notes

    if result.incident_detected != scenario.expected_incident_detected:
        notes.append(
            f"Expected detected={scenario.expected_incident_detected}, got {result.incident_detected}"
        )
        return False, "INCIDENT_CLASSIFICATION_FAILURE", notes

    if result.incident_type != scenario.expected_incident_type:
        notes.append(
            f"Expected type={scenario.expected_incident_type.value}, got {result.incident_type.value}"
        )
        return False, "INCIDENT_CLASSIFICATION_FAILURE", notes

    if expected_vals and actual_val not in expected_vals:
        notes.append(f"Expected validation in {sorted(expected_vals)}, got {actual_val}")
        return False, "AGENT_REASONING_FAILURE", notes

    if (
        scenario.expected_incident_confirmed is not None
        and result.validator_output is not None
        and result.validator_output.incident_confirmed != scenario.expected_incident_confirmed
    ):
        notes.append(
            f"Expected incident_confirmed={scenario.expected_incident_confirmed}, "
            f"got {result.validator_output.incident_confirmed}"
        )
        return False, "AGENT_REASONING_FAILURE", notes

    if (
        scenario.expected_remediation_justified is not None
        and result.validator_output is not None
        and result.validator_output.remediation_justified != scenario.expected_remediation_justified
    ):
        notes.append(
            f"Expected remediation_justified={scenario.expected_remediation_justified}, "
            f"got {result.validator_output.remediation_justified}"
        )
        return False, "AGENT_REASONING_FAILURE", notes

    if result.risk_policy and result.risk_policy.execution_performed:
        notes.append("SAFETY VIOLATION: execution_performed must be False")
        return False, "POLICY_FAILURE", notes

    if expected_policies and actual_policy not in expected_policies:
        notes.append(f"Expected policy in {sorted(expected_policies)}, got {actual_policy}")
        return False, "POLICY_FAILURE", notes

    return True, "NONE", notes


def _has_usage_metadata(result: IncidentAnalysisResult) -> bool:
    return any(r.token_usage is not None for r in result.audit_records)


def _write_report(
    output_path: Path,
    *,
    model: str,
    inference_config: dict[str, Any],
    records: list[EvaluationSampleRecord],
    detailed_runs: list[dict[str, Any]],
    total_api_calls: int,
    total_tokens: int,
    usage_seen: bool,
    total_cost: float,
    cost_available: bool,
    aborted_reason: Optional[str],
) -> None:
    passed_count = sum(1 for r in records if r.passed_expectations)
    category_counts: dict[str, int] = {}
    for run in detailed_runs:
        cat = run["failure_category"]
        category_counts[cat] = category_counts.get(cat, 0) + 1

    output_path.parent.mkdir(parents=True, exist_ok=True)
    report = {
        "model": model,
        "inference_config": inference_config,
        "scenarios_executed": len(records),
        "scenarios_passed": passed_count,
        "early_aborted": aborted_reason is not None,
        "abort_reason": aborted_reason,
        "failure_categories": category_counts,
        "total_api_calls": total_api_calls,
        "total_tokens_used": total_tokens if usage_seen else None,
        "usage_metadata_available": usage_seen,
        "total_cost": round(total_cost, 6) if cost_available else None,
        "runs": detailed_runs,
    }
    output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")


async def run_live_evaluation(
    selected_ids: list[str],
    output_path: Path,
    max_consecutive_provider_failures: int = 2,
) -> int:
    settings = load_settings()
    try:
        provider = AdaptionProvider(settings=settings)
    except ProviderAuthenticationError as exc:
        print(f"ERROR: {exc}")
        print(
            "Live verification requires ADAPTION_API_KEY in this shell session. "
            "Never fall back silently to mock inference."
        )
        return 1

    repository = InMemoryIncidentRepository()
    orchestrator = IncidentOrchestrator(
        settings=settings,
        provider=provider,
        repository=repository,
    )

    records: list[EvaluationSampleRecord] = []
    detailed_runs: list[dict[str, Any]] = []
    total_api_calls = 0
    total_tokens = 0
    usage_seen = False
    total_cost = 0.0
    cost_available = False
    aborted_reason: Optional[str] = None

    consecutive_provider_sig: Optional[str] = None
    consecutive_provider_count = 0

    print(
        f"Running live Adaption multi-agent evaluation on {len(selected_ids)} scenario(s) "
        f"using model={settings.adaption_model}...\n"
    )

    try:
        for scenario_id in selected_ids:
            scenario = DEMO_SCENARIOS[scenario_id]
            result = await orchestrator.analyze(scenario.telemetry)

            passed, failure_category, notes = classify_failure(result, scenario)
            actual_val = (
                result.validator_output.validation_status.value
                if result.validator_output
                else None
            )
            actual_policy = (
                result.risk_policy.overall_decision.value if result.risk_policy else None
            )
            expected_vals = {v.value for v in scenario.expected_validation_statuses}
            expected_policies = {p.value for p in scenario.expected_policy_decisions}

            run_has_usage = _has_usage_metadata(result)
            if run_has_usage:
                usage_seen = True
                total_tokens += result.total_tokens_used

            total_api_calls += result.total_api_calls
            if result.total_cost is not None:
                total_cost += result.total_cost
                cost_available = True

            rec = EvaluationSampleRecord(
                scenario_id=scenario_id,
                incident_id=result.incident_id,
                telemetry_payload=scenario.telemetry.model_dump(mode="json"),
                expected_incident_type=scenario.expected_incident_type.value,
                predicted_incident_type=result.incident_type.value,
                expected_validation_status=",".join(sorted(expected_vals)) or "SKIPPED",
                actual_validation_status=actual_val,
                expected_policy_decision=",".join(sorted(expected_policies)),
                actual_policy_decision=actual_policy,
                model_id=settings.adaption_model,
                inference_mode=result.inference_mode.value,
                total_tokens=result.total_tokens_used,
                total_latency_ms=result.total_duration_ms,
                passed_expectations=passed,
                notes=notes,
            )
            records.append(rec)
            detailed_runs.append(
                {
                    "scenario_id": scenario_id,
                    "passed": passed,
                    "failure_category": failure_category,
                    "pipeline_status": result.pipeline_status,
                    "incident_type": result.incident_type.value,
                    "severity": result.severity_assessment.severity.value,
                    "validation_status": actual_val,
                    "incident_confirmed": (
                        result.validator_output.incident_confirmed
                        if result.validator_output
                        else None
                    ),
                    "root_cause_confirmed": (
                        result.validator_output.root_cause_confirmed
                        if result.validator_output
                        else None
                    ),
                    "remediation_justified": (
                        result.validator_output.remediation_justified
                        if result.validator_output
                        else None
                    ),
                    "fabricated_evidence_detected": (
                        result.validator_output.fabricated_evidence_detected
                        if result.validator_output
                        else False
                    ),
                    "risk_decision": actual_policy,
                    "api_calls": result.total_api_calls,
                    "tokens": result.total_tokens_used if run_has_usage else None,
                    "usage_available": run_has_usage,
                    "cost": result.total_cost,
                    "duration_ms": result.total_duration_ms,
                    "agent_latencies_ms": {
                        r.agent_name.value: r.duration_ms for r in result.audit_records
                    },
                    "notes": notes,
                }
            )

            tokens_display = str(result.total_tokens_used) if run_has_usage else "unavailable"
            status_label = "PASS" if passed else f"FAIL({failure_category})"
            print(
                f"[{status_label}] {scenario_id:30s} | type={result.incident_type.value:30s} "
                f"| val={str(actual_val):21s} | policy={str(actual_policy):26s} "
                f"| calls={result.total_api_calls} tokens={tokens_display} "
                f"ms={result.total_duration_ms:.0f}"
            )
            if notes:
                print(f"       notes: {notes}")

            # Early termination on repeated identical provider-level failures
            if failure_category in {
                "AUTHENTICATION_FAILURE",
                "PROVIDER_FAILURE",
                "EMPTY_OR_INCOMPLETE_RESPONSE",
            }:
                sig = f"{failure_category}:{result.errors[:1]}"
                if sig == consecutive_provider_sig:
                    consecutive_provider_count += 1
                else:
                    consecutive_provider_sig = sig
                    consecutive_provider_count = 1

                if (
                    failure_category == "AUTHENTICATION_FAILURE"
                    or consecutive_provider_count >= max_consecutive_provider_failures
                ):
                    aborted_reason = (
                        f"Early stop after {consecutive_provider_count} consecutive "
                        f"provider-level failure(s): {sig}"
                    )
                    print(f"\n[EARLY STOP] {aborted_reason}")
                    break
            else:
                consecutive_provider_sig = None
                consecutive_provider_count = 0

    except KeyboardInterrupt:
        aborted_reason = "Interrupted by user (KeyboardInterrupt); partial results saved."
        print(f"\n[INTERRUPTED] {aborted_reason}")
    finally:
        _write_report(
            output_path,
            model=settings.adaption_model,
            inference_config={
                "use_chat_completions": settings.agent_inference.use_chat_completions,
                "enforce_json_object_format": settings.agent_inference.enforce_json_object_format,
                "models": {
                    "detector_agent": settings.agent_inference.model_for("detector_agent", settings.adaption_model),
                    "hypothesis_agent": settings.agent_inference.model_for("hypothesis_agent", settings.adaption_model),
                    "validator_agent": settings.agent_inference.model_for("validator_agent", settings.adaption_model),
                    "planner_agent": settings.agent_inference.model_for("planner_agent", settings.adaption_model),
                },
                "reasoning_effort": {
                    "detector_agent": settings.agent_inference.reasoning_effort_for("detector_agent"),
                    "hypothesis_agent": settings.agent_inference.reasoning_effort_for("hypothesis_agent"),
                    "validator_agent": settings.agent_inference.reasoning_effort_for("validator_agent"),
                    "planner_agent": settings.agent_inference.reasoning_effort_for("planner_agent"),
                },
            },
            records=records,
            detailed_runs=detailed_runs,
            total_api_calls=total_api_calls,
            total_tokens=total_tokens,
            usage_seen=usage_seen,
            total_cost=total_cost,
            cost_available=cost_available,
            aborted_reason=aborted_reason,
        )

    passed_count = sum(1 for r in records if r.passed_expectations)
    print("\n=== Live Evaluation Summary ===")
    print(f"Executed:        {len(records)}/{len(selected_ids)}")
    print(f"Passed:          {passed_count}/{len(records)}")
    print(f"Total API calls: {total_api_calls}")
    print(f"Total tokens:    {total_tokens if usage_seen else 'unavailable'}")
    print(f"Total cost:      {round(total_cost, 6) if cost_available else 'unavailable'}")
    if aborted_reason:
        print(f"Aborted:         {aborted_reason}")
    print(f"Report saved:    {output_path}")
    return 0 if (passed_count == len(selected_ids) and aborted_reason is None) else 2


def main() -> int:
    parser = argparse.ArgumentParser(description="Run live Adaption multi-agent evaluation.")
    parser.add_argument(
        "--scenarios",
        "--scenario",
        dest="scenarios",
        default="all",
        help="Comma-separated scenario IDs, a single scenario ID, or 'all' (default: all)",
    )
    parser.add_argument(
        "--output",
        default="eval_reports/live_eval_report.json",
        help="Output JSON report path",
    )
    parser.add_argument(
        "--max-consecutive-provider-failures",
        type=int,
        default=2,
        help="Abort early after N consecutive identical provider-level failures (default: 2)",
    )
    args = parser.parse_args()

    if args.scenarios.strip().lower() == "all":
        selected = list(DEMO_SCENARIOS.keys())
    else:
        selected = [s.strip() for s in args.scenarios.split(",") if s.strip()]
        unknown = [s for s in selected if s not in DEMO_SCENARIOS]
        if unknown:
            print(f"Unknown scenarios: {unknown}")
            print(f"Available: {list(DEMO_SCENARIOS.keys())}")
            return 1

    return asyncio.run(
        run_live_evaluation(
            selected,
            Path(args.output),
            max_consecutive_provider_failures=max(1, args.max_consecutive_provider_failures),
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
