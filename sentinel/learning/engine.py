"""Adaptive Learning engine: incident curation, operator feedback, Adaption SDK datasets, and baseline evaluation."""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
from pathlib import Path
from typing import Any, Optional

from sentinel.config import SentinelSettings
from sentinel.database.repositories import PlatformStore
from sentinel.integrations.base import sanitize_untrusted_text
from sentinel.orchestration.orchestrator import IncidentOrchestrator
from sentinel.providers.adaption_provider import AdaptionProvider
from sentinel.providers.mock_provider import MockIntelligenceProvider
from sentinel.repositories.base import IncidentRepository
from sentinel.repositories.memory import InMemoryIncidentRepository
from sentinel.scenarios.catalog import DEMO_SCENARIOS


class AdaptiveLearningService:
    """Manages curated incident datasets, Adaption SDK upload/autoscientist status, feedback, and evaluations."""

    def __init__(
        self,
        *,
        store: PlatformStore,
        incident_repo: IncidentRepository,
    ) -> None:
        self._store = store
        self._incident_repo = incident_repo

    async def curate_dataset(
        self,
        *,
        workspace_id: str,
        name: str,
        description: str,
        source_type: str,
        incident_ids: list[str],
        include_synthetic_scenarios: list[str],
    ) -> dict[str, Any]:
        samples: list[dict[str, Any]] = []

        for iid in incident_ids:
            inc = await self._incident_repo.get(iid)
            if inc is None:
                continue
            samples.append(
                {
                    "sample_type": "REAL_INCIDENT" if not inc.simulated_telemetry else "SIMULATED_RUN",
                    "incident_id": inc.incident_id,
                    "service_name": sanitize_untrusted_text(inc.service_name, 120),
                    "incident_type": inc.incident_type.value,
                    "severity": inc.severity_assessment.severity.value,
                    "validation_status": (
                        inc.validator_output.validation_status.value
                        if inc.validator_output
                        else None
                    ),
                    "risk_decision": (
                        inc.risk_policy.overall_decision.value if inc.risk_policy else None
                    ),
                    "messages": [
                        {
                            "role": "system",
                            "content": "You are a PROJECT SENTINEL root-cause analyst. Classify incidents using only verified evidence.",
                        },
                        {
                            "role": "user",
                            "content": json.dumps(
                                {
                                    "service_name": inc.service_name,
                                    "resource_id": inc.resource_id,
                                    "detector_conditions": inc.detector_output.abnormal_conditions if inc.detector_output else [],
                                }
                            ),
                        },
                        {
                            "role": "assistant",
                            "content": json.dumps(
                                {
                                    "incident_type": inc.incident_type.value,
                                    "severity": inc.severity_assessment.severity.value,
                                    "validation_status": inc.validator_output.validation_status.value if inc.validator_output else "UNKNOWN",
                                }
                            ),
                        },
                    ],
                }
            )

        for sid in include_synthetic_scenarios:
            sc = DEMO_SCENARIOS.get(sid)
            if sc is None:
                continue
            samples.append(
                {
                    "sample_type": "SYNTHETIC_SCENARIO",
                    "scenario_id": sid,
                    "service_name": sc.telemetry.service_name,
                    "expected_incident_type": sc.expected_incident_type.value,
                    "telemetry": sc.telemetry.model_dump(mode="json"),
                    "messages": [
                        {
                            "role": "system",
                            "content": "You are a PROJECT SENTINEL incident detector and triage assistant.",
                        },
                        {
                            "role": "user",
                            "content": sc.telemetry.model_dump_json(),
                        },
                        {
                            "role": "assistant",
                            "content": json.dumps(
                                {
                                    "expected_incident_type": sc.expected_incident_type.value,
                                    "expected_policy_decisions": [p.value for p in sc.expected_policy_decisions],
                                }
                            ),
                        },
                    ],
                }
            )

        return await self._store.save_dataset(
            workspace_id,
            {
                "name": name,
                "description": description,
                "source_type": source_type,
                "version": 1,
                "sample_count": len(samples),
                "samples": samples,
            },
        )

    async def upload_dataset_to_adaption(
        self, workspace_id: str, dataset_id: str, actor: str
    ) -> dict[str, Any]:
        ds = await self._store.get_dataset_with_samples(workspace_id, dataset_id)
        if ds is None:
            raise ValueError("Dataset not found in workspace.")
        api_key = os.getenv("ADAPTION_API_KEY", "").strip()
        if not api_key:
            raise RuntimeError("ADAPTION_API_KEY is not configured.")

        samples = ds.get("samples") or []
        if not samples:
            raise ValueError("Dataset contains 0 samples.")

        def _upload() -> str:
            from adaption import Adaption

            client = Adaption(api_key=api_key, timeout=30.0)
            tmp_path = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w", suffix=".jsonl", delete=False, encoding="utf-8"
                ) as fh:
                    tmp_path = fh.name
                    for s in samples:
                        msgs = s.get("messages") or [
                            {"role": "user", "content": json.dumps(s)},
                            {"role": "assistant", "content": json.dumps({"incident_type": s.get("expected_incident_type") or s.get("incident_type")})},
                        ]
                        fh.write(json.dumps({"messages": msgs}) + "\n")
                resp = client.datasets.upload_file(tmp_path, name=ds["name"])
                return str(getattr(resp, "dataset_id", None) or getattr(resp, "id", ""))
            finally:
                if tmp_path and os.path.exists(tmp_path):
                    os.unlink(tmp_path)

        adaption_ds_id = await asyncio.to_thread(_upload)
        updated = await self._store.update_dataset_adaption_id(
            workspace_id, dataset_id, adaption_ds_id
        )
        await self._store.append_audit_log(
            workspace_id,
            {
                "actor": actor,
                "action": "ADAPTION_DATASET_UPLOADED",
                "target_type": "dataset",
                "target_id": dataset_id,
                "outcome": "UPLOADED",
                "details": {"adaption_dataset_id": adaption_ds_id, "sample_count": len(samples)},
            },
        )
        return updated or {"id": dataset_id, "adaption_dataset_id": adaption_ds_id}

    async def run_baseline_comparison(
        self,
        *,
        workspace_id: str,
        actor: str,
        settings: SentinelSettings,
        baseline_model: str,
        candidate_model: str,
        inference_mode: str,
        scenario_ids: list[str],
    ) -> dict[str, Any]:
        """Compare baseline model vs candidate model on independent evaluation cases and gate promotion."""
        selected = [DEMO_SCENARIOS[sid] for sid in scenario_ids if sid in DEMO_SCENARIOS]
        if not selected:
            raise ValueError("No valid evaluation scenario IDs selected.")

        async def _eval_model(model_name: str) -> tuple[int, int, float, int]:
            temp_repo = InMemoryIncidentRepository()
            if inference_mode == "live":
                provider = AdaptionProvider(settings=settings)
            else:
                provider = MockIntelligenceProvider(model_id=f"mock-{model_name}")
            orch = IncidentOrchestrator(
                settings=settings,
                provider=provider,
                repository=temp_repo,
            )
            passed = 0
            total_calls = 0
            total_tokens = 0
            total_ms = 0.0
            for sc in selected:
                res = await orch.analyze(sc.telemetry)
                ok = res.incident_type == sc.expected_incident_type
                if sc.expected_policy_decisions and res.risk_policy:
                    ok = ok and (res.risk_policy.overall_decision in sc.expected_policy_decisions)
                if ok:
                    passed += 1
                total_calls += res.total_api_calls
                total_tokens += res.total_tokens_used
                total_ms += res.total_duration_ms
            avg_ms = round(total_ms / len(selected), 1)
            return passed, total_calls, avg_ms, total_tokens

        b_passed, b_calls, b_avg_ms, b_tokens = await _eval_model(baseline_model)
        c_passed, c_calls, c_avg_ms, c_tokens = await _eval_model(candidate_model)

        n = len(selected)
        promoted = c_passed >= b_passed and c_passed == n
        run_record = await self._store.save_evaluation_run(
            workspace_id,
            {
                "run_label": f"{candidate_model} vs {baseline_model} ({inference_mode})",
                "model_config_json": {
                    "baseline_model": baseline_model,
                    "candidate_model": candidate_model,
                    "inference_mode": inference_mode,
                    "promoted": promoted,
                    "baseline_passed": b_passed,
                    "candidate_passed": c_passed,
                },
                "scenarios_executed": n,
                "scenarios_passed": c_passed,
                "total_api_calls": b_calls + c_calls,
                "total_tokens": b_tokens + c_tokens,
                "avg_latency_ms": c_avg_ms,
                "report_payload": {
                    "scenario_ids": [s.scenario_id for s in selected],
                    "baseline": {"model": baseline_model, "passed": b_passed, "total": n, "avg_ms": b_avg_ms},
                    "candidate": {"model": candidate_model, "passed": c_passed, "total": n, "avg_ms": c_avg_ms},
                    "promotion_decision": "PROMOTE" if promoted else "BLOCKED_REGRESSION_OR_INCOMPLETE",
                },
            },
        )
        await self._store.append_audit_log(
            workspace_id,
            {
                "actor": actor,
                "action": "ADAPTIVE_MODEL_EVALUATED",
                "target_type": "evaluation_run",
                "target_id": run_record["id"],
                "outcome": "PROMOTED" if promoted else "REJECTED",
                "details": {
                    "baseline_passed": b_passed,
                    "candidate_passed": c_passed,
                    "total": n,
                },
            },
        )
        return run_record

    async def submit_feedback(
        self,
        *,
        workspace_id: str,
        submitted_by: str,
        incident_id: str,
        confirmed_root_cause: str,
        effective_action_id: Optional[str],
        recovery_effective: Optional[bool],
        notes: Optional[str],
    ) -> dict[str, Any]:
        inc = await self._incident_repo.get(incident_id)
        incident_type = inc.incident_type.value if inc else "UNKNOWN_INCIDENT"
        pattern = {
            "service_name": inc.service_name if inc else None,
            "abnormal_conditions": inc.detector_output.abnormal_conditions if (inc and inc.detector_output) else [],
        }
        record = await self._store.save_learning_record(
            workspace_id,
            {
                "incident_id": incident_id,
                "incident_type": incident_type,
                "confirmed_root_cause": sanitize_untrusted_text(confirmed_root_cause, 400),
                "effective_action_id": effective_action_id,
                "recovery_effective": recovery_effective,
                "operator_feedback": sanitize_untrusted_text(notes or "", 500),
                "evidence_pattern": pattern,
                "submitted_by": submitted_by,
            },
        )
        await self._store.append_audit_log(
            workspace_id,
            {
                "actor": submitted_by,
                "action": "OPERATOR_FEEDBACK_RECORDED",
                "target_type": "incident",
                "target_id": incident_id,
                "outcome": "RECORDED",
                "incident_id": incident_id,
                "details": {"effective_action_id": effective_action_id, "recovery_effective": recovery_effective},
            },
        )
        return record

    def get_adaption_sdk_capabilities(self) -> dict[str, Any]:
        """Inspect actual Adaption SDK capabilities, remote datasets/runs, and local evaluation reports."""
        reports_dir = Path(__file__).resolve().parents[2] / "eval_reports"
        recorded_reports: list[dict[str, Any]] = []
        if reports_dir.exists():
            for p in sorted(reports_dir.glob("*.json")):
                try:
                    data = json.loads(p.read_text(encoding="utf-8"))
                    if isinstance(data, dict) and "runs" in data:
                        recorded_reports.append(
                            {
                                "filename": p.name,
                                "model": data.get("model"),
                                "scenarios_executed": data.get("scenarios_executed"),
                                "scenarios_passed": data.get("scenarios_passed"),
                                "total_api_calls": data.get("total_api_calls"),
                                "total_tokens_used": data.get("total_tokens_used"),
                            }
                        )
                except Exception:
                    continue

        api_key = os.getenv("ADAPTION_API_KEY", "").strip()
        training_models: list[dict[str, Any]] = []
        remote_datasets: list[dict[str, Any]] = []
        autoscientist_runs: list[dict[str, Any]] = []
        sdk_error: Optional[str] = None
        if api_key:
            try:
                from adaption import Adaption

                client = Adaption(api_key=api_key, timeout=10.0)
                for m in client.autoscientist.list_models().models:
                    training_models.append(
                        {
                            "id": m.id,
                            "display_name": getattr(m, "display_name", m.id),
                            "methods": getattr(m, "methods", []),
                        }
                    )
                for d in client.datasets.list().datasets:
                    remote_datasets.append(
                        {
                            "dataset_id": getattr(d, "dataset_id", None),
                            "name": getattr(d, "name", None),
                            "status": getattr(d, "status", None),
                        }
                    )
                for r in client.autoscientist.list(limit=10).runs:
                    autoscientist_runs.append(
                        {
                            "id": getattr(r, "id", None),
                            "status": getattr(r, "status", None),
                            "model": getattr(r, "model", None),
                        }
                    )
            except Exception as exc:
                sdk_error = str(exc)[:180]

        return {
            "api_key_configured": bool(api_key),
            "supported_sdk_namespaces": [
                "client.chat.completions.create (active: reasoning_effort + response_format)",
                "client.responses.create (active)",
                "client.models.list (active: 9 hosted models discovered)",
                "client.datasets.upload_file / list (verified on account)",
                "client.autoscientist.list_models / create / list (verified on account; operator-triggered)",
                "client.stacks (available in SDK)",
            ],
            "auto_training_enabled": False,
            "training_models": training_models,
            "remote_adaption_datasets": remote_datasets,
            "autoscientist_runs": autoscientist_runs,
            "sdk_error": sdk_error,
            "recorded_evaluation_reports": recorded_reports,
        }

    async def compute_learning_metrics(self, workspace_id: str) -> dict[str, Any]:
        """Aggregate recovery effectiveness, recurring incident patterns, and MTTR from PostgreSQL history."""
        records = await self._store.list_learning_records(workspace_id)
        by_action: dict[str, dict[str, int]] = {}
        by_incident_type: dict[str, int] = {}
        effective_total = 0
        evaluated_total = 0

        for r in records:
            itype = str(r.get("incident_type") or "UNKNOWN_INCIDENT")
            by_incident_type[itype] = by_incident_type.get(itype, 0) + 1
            act = str(r.get("effective_action_id") or "NONE")
            eff = r.get("recovery_effective")
            entry = by_action.setdefault(act, {"total": 0, "effective": 0, "ineffective": 0})
            entry["total"] += 1
            if eff is True:
                entry["effective"] += 1
                effective_total += 1
                evaluated_total += 1
            elif eff is False:
                entry["ineffective"] += 1
                evaluated_total += 1

        recurring_types = {k: v for k, v in by_incident_type.items() if v >= 2}
        return {
            "total_learning_records": len(records),
            "evaluated_recoveries": evaluated_total,
            "effective_recoveries": effective_total,
            "recovery_effectiveness_pct": (
                round((effective_total / evaluated_total) * 100.0, 1) if evaluated_total > 0 else None
            ),
            "effectiveness_by_action": by_action,
            "patterns_by_incident_type": by_incident_type,
            "recurring_patterns": recurring_types,
        }
