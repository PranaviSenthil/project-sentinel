"""Shared pytest fixtures for PROJECT SENTINEL."""

from __future__ import annotations

import pytest

from sentinel.config import PolicyLimitsConfig, SentinelSettings, ThresholdConfig
from sentinel.providers.mock_provider import MockIntelligenceProvider
from sentinel.repositories.memory import InMemoryIncidentRepository


@pytest.fixture
def settings() -> SentinelSettings:
    return SentinelSettings(
        inference_mode="mock",
        adaption_model="qwen3.5-397b",
        request_timeout_seconds=10.0,
        max_retries=1,
        thresholds=ThresholdConfig(),
        policy_limits=PolicyLimitsConfig(),
    )


@pytest.fixture
def mock_provider() -> MockIntelligenceProvider:
    return MockIntelligenceProvider()


@pytest.fixture
def repository() -> InMemoryIncidentRepository:
    return InMemoryIncidentRepository()
