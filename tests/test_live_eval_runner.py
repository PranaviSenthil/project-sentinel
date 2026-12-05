"""Regression tests for scripts/run_live_eval.py early termination and failure categorization."""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from scripts import run_live_eval
from sentinel.providers.adaption_provider import AdaptionProvider
from sentinel.schemas.taxonomy import AgentName


@pytest.mark.asyncio
async def test_live_eval_terminates_early_on_repeated_provider_failure(
    tmp_path, monkeypatch
):
    incomplete_resp = SimpleNamespace(
        id="resp-fail",
        model="qwen3.5-397b",
        status="incomplete",
        error=None,
        incomplete_details=SimpleNamespace(reason="max_output_tokens"),
        output_text="",
        output=[SimpleNamespace(type="reasoning", content=None)],
        usage=SimpleNamespace(input_tokens=300, output_tokens=2048, total_tokens=2348, cost=0.002),
    )

    class FakeAdaptionProvider(AdaptionProvider):
        def __init__(self, settings, **_kwargs):
            fake_client = SimpleNamespace(
                responses=SimpleNamespace(create=AsyncMock(return_value=incomplete_resp))
            )
            super().__init__(settings=settings, api_key="test-key", client=fake_client)

    monkeypatch.setattr(run_live_eval, "AdaptionProvider", FakeAdaptionProvider)

    out_file = tmp_path / "live_report.json"
    scenarios = [
        "ec2_high_cpu",
        "ec2_unhealthy_instance",
        "docker_container_stopped",
        "healthy",
    ]
    exit_code = await run_live_eval.run_live_evaluation(
        scenarios,
        out_file,
        max_consecutive_provider_failures=2,
    )

    assert exit_code == 2
    report = json.loads(out_file.read_text(encoding="utf-8"))
    # Should abort after 2 identical empty/incomplete responses instead of running all 4
    assert report["scenarios_executed"] == 2
    assert report["early_aborted"] is True
    assert report["failure_categories"]["EMPTY_OR_INCOMPLETE_RESPONSE"] == 2
    assert report["usage_metadata_available"] is True
    assert report["total_tokens_used"] == 4696
    assert report["runs"][0]["risk_decision"] == "BLOCKED"
