"""Adaption-powered read-only Natural-Language Operational Assistant."""

from __future__ import annotations

import asyncio
import json
import os
from typing import Any, Optional

from adaption import Adaption

from sentinel.config import SentinelSettings
from sentinel.database.repositories import PlatformStore
from sentinel.integrations.base import sanitize_untrusted_text
from sentinel.repositories.base import IncidentRepository


class SentinelOperationalAssistant:
    """Answers SRE questions strictly from authorized workspace telemetry, incidents, and recovery logs."""

    def __init__(
        self,
        *,
        settings: SentinelSettings,
        store: PlatformStore,
        incident_repo: IncidentRepository,
    ) -> None:
        self._settings = settings
        self._store = store
        self._incident_repo = incident_repo

    async def answer_question(
        self,
        *,
        workspace_id: str,
        question: str,
        application_id: Optional[str] = None,
    ) -> dict[str, Any]:
        apps = await self._store.list_applications(workspace_id)
        if application_id:
            apps = [a for a in apps if a["id"] == application_id]
        incidents = (await self._incident_repo.list_all(limit=15))
        executions = await self._store.list_recovery_executions(workspace_id)
        integrations = await self._store.list_integrations(workspace_id)

        context = {
            "applications": [
                {
                    "id": a["id"],
                    "name": a["name"],
                    "environment": a["environment"],
                    "monitoring_status": a.get("monitoring_status"),
                    "last_checked_at": str(a.get("last_checked_at")),
                }
                for a in apps[:10]
            ],
            "recent_incidents": [
                {
                    "incident_id": i.incident_id,
                    "service_name": i.service_name,
                    "resource_id": i.resource_id,
                    "incident_type": i.incident_type.value,
                    "severity": i.severity_assessment.severity.value,
                    "validation_status": i.validator_output.validation_status.value if i.validator_output else None,
                    "risk_decision": i.risk_policy.overall_decision.value if i.risk_policy else None,
                    "summary": i.detector_output.detection_summary if i.detector_output else None,
                    "simulated": i.simulated_telemetry,
                    "created_at": i.created_at.isoformat(),
                }
                for i in incidents[:10]
            ],
            "recent_recoveries": [
                {
                    "action_id": e["action_id"],
                    "target_resource_id": e["target_resource_id"],
                    "mode": e["mode"],
                    "status": e["status"],
                }
                for e in executions[:10]
            ],
            "integrations": [
                {
                    "display_name": it["display_name"],
                    "status": it["status"],
                    "capability_state": it["capability_state"],
                }
                for it in integrations[:12]
            ],
        }

        safe_question = sanitize_untrusted_text(question, 800)
        api_key = os.getenv("ADAPTION_API_KEY", "").strip()
        if not api_key or self._settings.inference_mode == "mock":
            return {
                "answer": (
                    f"[Offline Summary] Workspace has {len(apps)} registered application(s), "
                    f"{len(incidents)} recorded incident(s), and {len(executions)} recovery execution record(s). "
                    "Enable live Adaption mode with ADAPTION_API_KEY for full conversational synthesis."
                ),
                "mode": "offline_summary",
                "context_counts": {
                    "applications": len(apps),
                    "incidents": len(incidents),
                    "recoveries": len(executions),
                },
            }

        model = self._settings.agent_inference.model_for(
            "detector_agent", self._settings.adaption_model
        )
        system_prompt = (
            "You are SENTINEL Operational Assistant. Answer the SRE's question using ONLY the provided "
            "workspace context JSON. Cite incident_ids, timestamps, and resource_ids. NEVER invent infrastructure "
            "data or claim unauthorized actions can bypass policy."
        )
        client = Adaption(api_key=api_key, timeout=45.0, max_retries=1)
        resp = await asyncio.to_thread(
            client.chat.completions.create,
            model=model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": json.dumps({"question": safe_question, "context": context})},
            ],
            reasoning_effort="low",
        )
        answer_text = (resp.choices[0].message.content or "").strip() if resp.choices else ""
        return {
            "answer": answer_text or "No response generated.",
            "mode": "live_adaption",
            "model": getattr(resp, "model", model),
            "tokens": getattr(resp.usage, "total_tokens", None) if getattr(resp, "usage", None) else None,
        }
