"""Universal Integration Registry & Adapter Factory."""

from __future__ import annotations

from typing import Optional

from sentinel.integrations.aws_adapter import AwsMultiServiceAdapter
from sentinel.integrations.base import IntegrationAdapter
from sentinel.integrations.catalog import CATALOG_BY_KEY, INTEGRATION_CATALOG
from sentinel.integrations.docker_adapter import DockerAdapter
from sentinel.integrations.http_adapter import HttpEndpointAdapter
from sentinel.integrations.postgres_adapter import PostgresAdapter
from sentinel.integrations.prometheus_adapter import KubernetesAdapter, PrometheusAdapter
from sentinel.integrations.system_adapter import SystemPsutilAdapter

_ADAPTER_REGISTRY: dict[str, IntegrationAdapter] = {
    "aws_ec2": AwsMultiServiceAdapter(),
    "aws_ecs": AwsMultiServiceAdapter(),
    "aws_sqs": AwsMultiServiceAdapter(),
    "linux_host_psutil": SystemPsutilAdapter(),
    "ebs_efs_storage": SystemPsutilAdapter(),
    "docker": DockerAdapter(),
    "background_workers": DockerAdapter(),
    "http_endpoint": HttpEndpointAdapter(),
    "postgresql": PostgresAdapter(),
    "prometheus": PrometheusAdapter(),
    "kubernetes": KubernetesAdapter(),
}


def get_adapter(provider_key: str) -> Optional[IntegrationAdapter]:
    return _ADAPTER_REGISTRY.get(provider_key)


__all__ = [
    "CATALOG_BY_KEY",
    "INTEGRATION_CATALOG",
    "IntegrationAdapter",
    "get_adapter",
]
