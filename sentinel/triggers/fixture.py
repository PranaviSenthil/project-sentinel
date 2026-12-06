"""Isolated loopback HTTP controlled failure fixture for non-destructive incident & AI verification."""

from __future__ import annotations

import json
import secrets
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional
from urllib.parse import urlparse


@dataclass
class FixtureScenarioConfig:
    mode: str = "healthy_200"  # healthy_200 | http_503 | http_500 | http_404 | http_502 | service_stopped | high_latency | timeout | intermittent
    delay_ms: int = 2400
    timeout_sleep_s: float = 12.0
    failure_ratio: float = 0.5
    counter: int = 0
    recovered: bool = False


class ControlledFailureFixture:
    """Thread-safe ephemeral loopback HTTP server bound only to 127.0.0.1 with per-process auth token."""

    def __init__(self) -> None:
        self._token = secrets.token_urlsafe(24)
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._scenarios: dict[str, FixtureScenarioConfig] = {}
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._port: Optional[int] = None

    @property
    def token(self) -> str:
        return self._token

    @property
    def base_url(self) -> str:
        if self._port is None:
            raise RuntimeError("ControlledFailureFixture has not been started.")
        return f"http://127.0.0.1:{self._port}"

    def start(self) -> str:
        if self._server is not None:
            return self.base_url

        fixture = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _handle_req(self, send_body: bool) -> None:
                provided = self.headers.get("X-Sentinel-Fixture-Token", "")
                if not secrets.compare_digest(provided, fixture._token):
                    payload = json.dumps({"error": "unauthorized_fixture_call"}).encode("utf-8")
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    if send_body:
                        self.wfile.write(payload)
                    return

                parsed = urlparse(self.path)
                corr_id = self.headers.get("X-Sentinel-Correlation-Id", "default")
                with fixture._lock:
                    cfg = fixture._scenarios.get(corr_id)
                    if cfg is None:
                        cfg = FixtureScenarioConfig()
                        fixture._scenarios[corr_id] = cfg
                    cfg.counter += 1
                    seq = cfg.counter
                    mode = "healthy_200" if cfg.recovered else cfg.mode
                    delay_ms = cfg.delay_ms
                    timeout_sleep_s = cfg.timeout_sleep_s
                    failure_ratio = cfg.failure_ratio

                if parsed.path.endswith("/health"):
                    status_code = 200
                    body: dict[str, Any] = {
                        "fixture": "sentinel-controlled-target",
                        "correlation_id": corr_id,
                        "sequence": seq,
                        "mode": mode,
                        "status": "healthy" if mode == "healthy_200" else "degraded",
                    }
                    if mode == "http_503":
                        status_code = 503
                        body["error"] = "Controlled HTTP 503 Service Unavailable (upstream pool exhausted)"
                    elif mode == "http_500":
                        status_code = 500
                        body["error"] = "Controlled HTTP 500 Internal Server Error"
                    elif mode == "http_404":
                        status_code = 404
                        body["error"] = "Controlled HTTP 404 Not Found (missing downstream endpoint)"
                    elif mode == "http_502":
                        status_code = 502
                        body["error"] = "Controlled HTTP 502 Bad Gateway (invalid upstream response)"
                    elif mode == "service_stopped":
                        status_code = 503
                        body["error"] = "Controlled Service Stopped (503 Service Unavailable — upstream process halted)"
                    elif mode == "high_latency":
                        fixture._sleep_interruptible(min(delay_ms / 1000.0, 5.0))
                        status_code = 200
                        body["delayed_ms"] = delay_ms
                    elif mode == "timeout":
                        fixture._sleep_interruptible(min(timeout_sleep_s, 15.0))
                        status_code = 504
                        body["error"] = "Controlled Gateway Timeout"
                    elif mode == "intermittent":
                        fail_every_n = max(1, round(1.0 / max(failure_ratio, 0.1)))
                        if seq % fail_every_n == 1:
                            status_code = 503
                            body["error"] = f"Controlled intermittent 503 failure at sequence {seq}"
                        else:
                            status_code = 200
                            body["status"] = "intermittent_ok"
                else:
                    status_code = 200
                    body = {"fixture": "sentinel-controlled-target", "ok": True}

                raw = json.dumps(body).encode("utf-8")
                self.send_response(status_code)
                self.send_header("Content-Type", "application/json")
                self.send_header("X-Sentinel-Fixture-Mode", mode)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                if send_body:
                    try:
                        self.wfile.write(raw)
                    except OSError:
                        pass

            def do_GET(self) -> None:
                self._handle_req(True)

            def do_HEAD(self) -> None:
                self._handle_req(False)

            def do_OPTIONS(self) -> None:
                self.send_response(204)
                self.send_header("Allow", "GET, HEAD, OPTIONS")
                self.send_header("Content-Length", "0")
                self.end_headers()

        ThreadingHTTPServer.allow_reuse_address = True
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._port = int(self._server.server_address[1])
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="SentinelControlledFixture",
            daemon=True,
        )
        self._thread.start()
        return self.base_url

    def _sleep_interruptible(self, seconds: float) -> None:
        end = time.monotonic() + max(0.0, seconds)
        while time.monotonic() < end and not self._stop_event.is_set():
            time.sleep(min(0.1, end - time.monotonic()))

    def configure_correlation(
        self,
        correlation_id: str,
        *,
        mode: str,
        delay_ms: int = 2400,
        timeout_sleep_s: float = 12.0,
        failure_ratio: float = 0.5,
    ) -> str:
        self.start()
        with self._lock:
            self._scenarios[correlation_id] = FixtureScenarioConfig(
                mode=mode,
                delay_ms=delay_ms,
                timeout_sleep_s=timeout_sleep_s,
                failure_ratio=failure_ratio,
                counter=0,
                recovered=False,
            )
        return f"{self.base_url}/controlled/{correlation_id}/health"

    def mark_recovered(self, correlation_id: str) -> None:
        with self._lock:
            cfg = self._scenarios.get(correlation_id)
            if cfg is not None:
                cfg.recovered = True
                cfg.mode = "healthy_200"

    def release_correlation(self, correlation_id: str) -> None:
        with self._lock:
            self._scenarios.pop(correlation_id, None)

    def stop(self) -> None:
        self._stop_event.set()
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:
                pass
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        self._port = None
