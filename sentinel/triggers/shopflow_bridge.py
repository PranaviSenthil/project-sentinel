"""Real HTTP session-scoped integration bridge for AWS-deployed SHOPFLOW demo API.

Interacts ONLY with SHOPFLOW's explicit isolated demo-session endpoints
(/api/v1/auth/demo-login, /api/v1/checkout/session, /api/v1/demo-payments/*)
so production customer traffic is never disrupted.
"""

from __future__ import annotations

import asyncio
import threading
import time
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse

import httpx

from sentinel.integrations.base import sanitize_untrusted_text


class ShopFlowBridgeError(RuntimeError):
    """Raised when SHOPFLOW demo session API returns an unexpected error."""


class ShopFlowClientBridge:
    """Executes real isolated session faults, verification probes, and recovery on SHOPFLOW."""

    _session_lock = threading.Lock()
    _session_cache: dict[str, str] = {}
    _workspace_sync: dict[str, dict[str, Any]] = {}

    @classmethod
    def cache_session(cls, payment_id: str, cookie_val: str) -> None:
        with cls._session_lock:
            if len(cls._session_cache) > 200:
                oldest = next(iter(cls._session_cache))
                cls._session_cache.pop(oldest, None)
            cls._session_cache[payment_id] = cookie_val

    @classmethod
    def get_cached_session(cls, payment_id: str) -> Optional[str]:
        with cls._session_lock:
            return cls._session_cache.get(payment_id)

    @classmethod
    def set_workspace_sync(
        cls,
        workspace_id: str,
        *,
        meta: dict[str, Any],
        cookie_val: Optional[str] = None,
    ) -> dict[str, Any]:
        clean_meta = {k: v for k, v in meta.items() if k != "sf_session_cookie"}
        with cls._session_lock:
            existing = dict(cls._workspace_sync.get(workspace_id) or {})
            merged = {**existing, **clean_meta}
            if cookie_val:
                merged["_cookie"] = cookie_val
            cls._workspace_sync[workspace_id] = merged
            return {k: v for k, v in merged.items() if k != "_cookie"}

    @classmethod
    def get_workspace_sync(cls, workspace_id: str) -> tuple[Optional[dict[str, Any]], Optional[str]]:
        with cls._session_lock:
            entry = cls._workspace_sync.get(workspace_id)
            if not entry:
                return None, None
            cookie_val = entry.get("_cookie")
            meta = {k: v for k, v in entry.items() if k != "_cookie"}
            return meta, cookie_val

    @staticmethod
    def parse_payment_session_id(raw_ref: Optional[str]) -> Optional[str]:
        val = (raw_ref or "").strip()
        if not val:
            return None
        if "://" in val or "sessionId=" in val:
            parsed = urlparse(val)
            qs = parse_qs(parsed.query)
            sid = (qs.get("sessionId") or qs.get("paymentId") or [None])[0]
            if sid:
                return sid.strip()
        return val.split("?")[0].split("/")[-1].strip() or None

    @staticmethod
    def normalize_base_url(app_url: str) -> str:
        parsed = urlparse((app_url or "").strip())
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError(f"Invalid SHOPFLOW base URL: {app_url!r}")
        return f"{parsed.scheme}://{parsed.netloc}"

    async def probe_health(self, app_url: str) -> dict[str, Any]:
        base = self.normalize_base_url(app_url)
        t0 = time.perf_counter()
        async with httpx.AsyncClient(base_url=base, timeout=10.0, follow_redirects=False) as client:
            resp = await client.get("/api/v1/health")
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        payload = resp.json() if "application/json" in resp.headers.get("content-type", "") else {}
        return {
            "url": f"{base}/api/v1/health",
            "status_code": resp.status_code,
            "latency_ms": latency_ms,
            "ok": 200 <= resp.status_code < 400 and payload.get("status") == "ok",
            "service": payload.get("service"),
            "demo_simulation_enabled": bool(payload.get("demoSimulationEnabled")),
            "timestamp": payload.get("timestamp") or datetime.now(timezone.utc).isoformat(),
        }

    async def _get_demo_session_cookie(
        self, client: httpx.AsyncClient, explicit_cookie: Optional[str] = None
    ) -> tuple[str, dict[str, Any]]:
        if explicit_cookie and explicit_cookie.strip():
            raw = explicit_cookie.strip()
            cookie_val = raw.split("=", 1)[1] if raw.startswith("sf_session=") else raw
            me = await client.get("/api/v1/auth/me", headers={"Cookie": f"sf_session={cookie_val}"})
            if me.status_code == 200:
                user = me.json().get("user") or {}
                if not user.get("isDemoAccount"):
                    raise ShopFlowBridgeError(
                        "Safety guard blocked fault injection: supplied session is NOT a demo account."
                    )
                return cookie_val, user

        login_resp = await client.post("/api/v1/auth/demo-login")
        if login_resp.status_code != 200:
            raise ShopFlowBridgeError(
                f"SHOPFLOW demo-login failed with HTTP {login_resp.status_code}: {sanitize_untrusted_text(login_resp.text, 200)}"
            )
        sf_cookie = login_resp.cookies.get("sf_session")
        if not sf_cookie:
            raise ShopFlowBridgeError("SHOPFLOW demo-login succeeded but did not issue sf_session cookie.")
        user = login_resp.json().get("user") or {}
        if not user.get("isDemoAccount"):
            raise ShopFlowBridgeError("Safety guard blocked: authenticated user is not a demo account.")
        return sf_cookie, user

    async def _create_pending_demo_payment(
        self,
        client: httpx.AsyncClient,
        hdrs: dict[str, str],
    ) -> tuple[dict[str, Any], dict[str, Any], str, str, float]:
        addr_r = await client.get("/api/v1/addresses", headers=hdrs)
        prod_r = await client.get("/api/v1/products?limit=1", headers=hdrs)
        if addr_r.status_code != 200 or prod_r.status_code != 200:
            raise ShopFlowBridgeError("Failed fetching SHOPFLOW demo address or product catalog.")

        addr_data = addr_r.json()
        addrs = addr_data.get("items") or addr_data.get("addresses") or (addr_data if isinstance(addr_data, list) else [])
        prods = prod_r.json().get("items") or []
        if not addrs or not prods:
            raise ShopFlowBridgeError("SHOPFLOW demo account lacks addresses or products to start test checkout.")

        addr_id = addrs[0]["id"]
        prod = prods[0]
        t0 = time.perf_counter()
        cs_r = await client.post(
            "/api/v1/checkout/session",
            headers=hdrs,
            json={
                "addressId": addr_id,
                "paymentMethod": "upi",
                "deliverySpeed": "std",
                "buyNow": {"productId": prod["id"], "qty": 1},
            },
        )
        if cs_r.status_code not in {200, 201}:
            raise ShopFlowBridgeError(
                f"SHOPFLOW checkout session creation failed ({cs_r.status_code}): {sanitize_untrusted_text(cs_r.text, 200)}"
            )
        checkout_session_id = cs_r.json()["session"]["id"]

        ps_r = await client.post(
            "/api/v1/demo-payments/session",
            headers=hdrs,
            json={"checkoutSessionId": checkout_session_id},
        )
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if ps_r.status_code not in {200, 201}:
            raise ShopFlowBridgeError(
                f"SHOPFLOW demo payment session creation failed ({ps_r.status_code}): {sanitize_untrusted_text(ps_r.text, 200)}"
            )
        payment_obj = ps_r.json().get("payment") or {}
        payment_id = payment_obj["id"]
        return payment_obj, prod, checkout_session_id, payment_id, latency_ms

    async def sync_mobile_session(
        self,
        app_url: str,
        *,
        workspace_id: str,
        sf_session_cookie: Optional[str] = None,
        payment_session_ref: Optional[str] = None,
        create_pending_if_missing: bool = True,
    ) -> dict[str, Any]:
        """Bind SENTINEL to an active SHOPFLOW mobile demo session or prepare a synced PENDING session."""
        base = self.normalize_base_url(app_url)
        supplied_pay_id = self.parse_payment_session_id(payment_session_ref)
        _, existing_cookie = self.get_workspace_sync(workspace_id)
        eff_cookie = (sf_session_cookie or "").strip() or (
            self.get_cached_session(supplied_pay_id) if supplied_pay_id else None
        ) or existing_cookie

        async with httpx.AsyncClient(base_url=base, timeout=12.0, follow_redirects=False) as client:
            sf_cookie, demo_user = await self._get_demo_session_cookie(client, eff_cookie)
            hdrs = {"Cookie": f"sf_session={sf_cookie}"}

            payment_obj: dict[str, Any] = {}
            prod: dict[str, Any] = {}
            checkout_session_id = ""
            payment_id = supplied_pay_id or ""

            if payment_id:
                get_r = await client.get(f"/api/v1/demo-payments/{payment_id}", headers=hdrs)
                if get_r.status_code == 200:
                    payment_obj = get_r.json().get("payment") or {}
                    checkout_session_id = str(payment_obj.get("checkoutSessionId") or "")
                elif not create_pending_if_missing:
                    raise ShopFlowBridgeError(
                        f"SHOPFLOW demo payment '{payment_id}' not found in this demo session (HTTP {get_r.status_code})."
                    )
                else:
                    payment_id = ""

            if not payment_id and create_pending_if_missing:
                payment_obj, prod, checkout_session_id, payment_id, _ = await self._create_pending_demo_payment(
                    client, hdrs
                )

            if payment_id:
                self.cache_session(payment_id, sf_cookie)

            sync_meta = {
                "connected": True,
                "base_url": base,
                "synced_at": datetime.now(timezone.utc).isoformat(),
                "demo_user": {
                    "id": demo_user.get("id"),
                    "email": demo_user.get("email"),
                    "name": demo_user.get("name"),
                },
                "payment_id": payment_id or None,
                "checkout_session_id": checkout_session_id or payment_obj.get("checkoutSessionId"),
                "tx_ref": payment_obj.get("txRef"),
                "payment_status": payment_obj.get("status") or ("PENDING" if payment_id else "AUTHENTICATED"),
                "amount_inr": payment_obj.get("amountInr"),
                "product_title": prod.get("title"),
                "shopflow_demo_url": f"{base}/payment/demo?sessionId={payment_id}" if payment_id else base,
                "auto_poll_supported": True,
                "note": (
                    "Open shopflow_demo_url on mobile (logged in as aarav@shopflow.demo) — "
                    "SHOPFLOW polls every 5s while PENDING so errors triggered from SENTINEL appear without refreshing."
                ),
            }
            return self.set_workspace_sync(workspace_id, meta=sync_meta, cookie_val=sf_cookie)

    async def get_synced_session_status(
        self,
        app_url: str,
        *,
        workspace_id: str,
    ) -> dict[str, Any]:
        meta, cookie_val = self.get_workspace_sync(workspace_id)
        if not meta:
            return {
                "connected": False,
                "base_url": self.normalize_base_url(app_url) if app_url else None,
                "payment_id": None,
                "payment_status": None,
                "shopflow_demo_url": None,
            }
        pay_id = meta.get("payment_id")
        base = meta.get("base_url") or self.normalize_base_url(app_url)
        if pay_id and cookie_val:
            try:
                async with httpx.AsyncClient(base_url=base, timeout=8.0, follow_redirects=False) as client:
                    resp = await client.get(f"/api/v1/demo-payments/{pay_id}", headers={"Cookie": f"sf_session={cookie_val}"})
                    if resp.status_code == 200:
                        pay = resp.json().get("payment") or {}
                        meta = self.set_workspace_sync(
                            workspace_id,
                            meta={
                                **meta,
                                "payment_status": pay.get("status") or meta.get("payment_status"),
                                "tx_ref": pay.get("txRef") or meta.get("tx_ref"),
                                "order_id": pay.get("orderId"),
                            },
                        )
            except Exception:
                pass
        return meta

    async def trigger_demo_payment_failure(
        self,
        app_url: str,
        *,
        workspace_id: Optional[str] = None,
        sf_session_cookie: Optional[str] = None,
        payment_session_ref: Optional[str] = None,
    ) -> dict[str, Any]:
        """Trigger failure on the synchronized SHOPFLOW mobile demo payment session (or prepare a PENDING one first)."""
        base = self.normalize_base_url(app_url)
        supplied_pay_id = self.parse_payment_session_id(payment_session_ref)
        ws_meta, ws_cookie = self.get_workspace_sync(workspace_id) if workspace_id else (None, None)
        target_pay_id = supplied_pay_id or (ws_meta.get("payment_id") if ws_meta else None)
        eff_cookie = (sf_session_cookie or "").strip() or (
            self.get_cached_session(target_pay_id) if target_pay_id else None
        ) or ws_cookie

        async with httpx.AsyncClient(base_url=base, timeout=12.0, follow_redirects=False) as client:
            sf_cookie, demo_user = await self._get_demo_session_cookie(client, eff_cookie)
            hdrs = {"Cookie": f"sf_session={sf_cookie}"}

            prod: dict[str, Any] = {}
            checkout_session_id = ""
            payment_id = ""
            t0 = time.perf_counter()

            # Reuse synchronized PENDING payment session if valid so mobile viewport updates without refresh
            if target_pay_id:
                existing_r = await client.get(f"/api/v1/demo-payments/{target_pay_id}", headers=hdrs)
                if existing_r.status_code == 200:
                    existing_pay = existing_r.json().get("payment") or {}
                    st = str(existing_pay.get("status") or "").upper()
                    if st == "PENDING":
                        payment_id = target_pay_id
                        checkout_session_id = str(existing_pay.get("checkoutSessionId") or "")
                    elif st in {"FAILED", "EXPIRED", "CANCELLED"}:
                        regen_r = await client.post(f"/api/v1/demo-payments/{target_pay_id}/regenerate", headers=hdrs)
                        if regen_r.status_code == 200:
                            rp = regen_r.json().get("payment") or {}
                            payment_id = str(rp.get("id") or target_pay_id)
                            checkout_session_id = str(rp.get("checkoutSessionId") or existing_pay.get("checkoutSessionId") or "")

            if not payment_id:
                _, prod, checkout_session_id, payment_id, _ = await self._create_pending_demo_payment(client, hdrs)

            fail_r = await client.post(
                f"/api/v1/demo-payments/{payment_id}/simulate-failure",
                headers=hdrs,
            )
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            if fail_r.status_code != 200:
                raise ShopFlowBridgeError(
                    f"SHOPFLOW simulate-failure returned {fail_r.status_code}: {sanitize_untrusted_text(fail_r.text, 200)}"
                )
            payment_obj = fail_r.json().get("payment") or {}

            # Confirm persisted failure status via independent GET and cache session strictly in memory
            verify_r = await client.get(f"/api/v1/demo-payments/{payment_id}", headers=hdrs)
            verified_payment = verify_r.json().get("payment") if verify_r.status_code == 200 else payment_obj
            self.cache_session(payment_id, sf_cookie)
            if workspace_id:
                self.set_workspace_sync(
                    workspace_id,
                    meta={
                        "connected": True,
                        "base_url": base,
                        "synced_at": datetime.now(timezone.utc).isoformat(),
                        "demo_user": {
                            "id": demo_user.get("id"),
                            "email": demo_user.get("email"),
                            "name": demo_user.get("name"),
                        },
                        "payment_id": payment_id,
                        "checkout_session_id": checkout_session_id or verified_payment.get("checkoutSessionId"),
                        "tx_ref": verified_payment.get("txRef") or payment_obj.get("txRef"),
                        "payment_status": verified_payment.get("status") or payment_obj.get("status"),
                        "amount_inr": verified_payment.get("amountInr") or payment_obj.get("amountInr"),
                        "shopflow_demo_url": f"{base}/payment/demo?sessionId={payment_id}",
                        "auto_poll_supported": True,
                    },
                    cookie_val=sf_cookie,
                )

            return {
                "base_url": base,
                "demo_user": {
                    "id": demo_user.get("id"),
                    "email": demo_user.get("email"),
                    "name": demo_user.get("name"),
                },
                "session_ref": f"sf-sess-{payment_id[:10]}",
                "synchronized_existing_session": bool(target_pay_id and target_pay_id == payment_id),
                "product_id": prod.get("id"),
                "product_title": prod.get("title") or (ws_meta.get("product_title") if ws_meta else None),
                "checkout_session_id": checkout_session_id or verified_payment.get("checkoutSessionId"),
                "payment_id": payment_id,
                "tx_ref": verified_payment.get("txRef") or payment_obj.get("txRef"),
                "payment_status": verified_payment.get("status") or payment_obj.get("status"),
                "failure_reason": verified_payment.get("failureReason") or payment_obj.get("failureReason") or "DEMO_PAYMENT_FAILED",
                "amount_inr": verified_payment.get("amountInr") or payment_obj.get("amountInr"),
                "latency_ms": latency_ms,
                "shopflow_demo_url": f"{base}/payment/demo?sessionId={payment_id}",
                "raw_response": sanitize_untrusted_text(fail_r.text, 280),
            }

    async def rectify_and_verify_demo_payment(
        self,
        app_url: str,
        *,
        payment_id: str,
        workspace_id: Optional[str] = None,
        sf_session_cookie: Optional[str] = None,
    ) -> dict[str, Any]:
        """Rectify an authorized failed SHOPFLOW demo payment session via regenerate + simulate-success and verify."""
        base = self.normalize_base_url(app_url)
        _, ws_cookie = self.get_workspace_sync(workspace_id) if workspace_id else (None, None)
        eff_cookie = (sf_session_cookie or "").strip() or self.get_cached_session(payment_id) or ws_cookie
        async with httpx.AsyncClient(base_url=base, timeout=12.0, follow_redirects=False) as client:
            sf_cookie, _demo_user = await self._get_demo_session_cookie(client, eff_cookie)
            hdrs = {"Cookie": f"sf_session={sf_cookie}"}

            t0 = time.perf_counter()
            regen_r = await client.post(
                f"/api/v1/demo-payments/{payment_id}/regenerate",
                headers=hdrs,
            )
            if regen_r.status_code != 200:
                raise ShopFlowBridgeError(
                    f"SHOPFLOW payment regenerate failed ({regen_r.status_code}): {sanitize_untrusted_text(regen_r.text, 200)}"
                )
            regen_pay = regen_r.json().get("payment") or {}
            active_pay_id = regen_pay.get("id") or payment_id

            ok_r = await client.post(
                f"/api/v1/demo-payments/{active_pay_id}/simulate-success",
                headers=hdrs,
            )
            if ok_r.status_code != 200:
                raise ShopFlowBridgeError(
                    f"SHOPFLOW payment recovery failed ({ok_r.status_code}): {sanitize_untrusted_text(ok_r.text, 200)}"
                )
            recovered_pay = ok_r.json().get("payment") or {}

            # Independent two-pass verification on SHOPFLOW payment state + API health (concurrent per pass)
            ver1, h1 = await asyncio.gather(
                client.get(f"/api/v1/demo-payments/{active_pay_id}", headers=hdrs),
                client.get("/api/v1/health"),
            )
            ver2, h2 = await asyncio.gather(
                client.get(f"/api/v1/demo-payments/{active_pay_id}", headers=hdrs),
                client.get("/api/v1/health"),
            )
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

            p1 = ver1.json().get("payment") if ver1.status_code == 200 else {}
            p2 = ver2.json().get("payment") if ver2.status_code == 200 else {}
            st_final = str(p2.get("status") or recovered_pay.get("status") or "").upper()
            pay_ok = st_final in {"PAID", "SUCCEEDED", "COMPLETED", "SUCCESS"}
            health_ok = (h1.status_code == 200 and h2.status_code == 200)
            order_id = p2.get("orderId") or recovered_pay.get("orderId")
            tx_ref = p2.get("txRef") or recovered_pay.get("txRef")

            if workspace_id:
                self.set_workspace_sync(
                    workspace_id,
                    meta={
                        "connected": True,
                        "base_url": base,
                        "payment_id": active_pay_id,
                        "payment_status": st_final or "SUCCESS",
                        "tx_ref": tx_ref,
                        "order_id": order_id,
                        "shopflow_demo_url": f"{base}/payment/demo?sessionId={active_pay_id}",
                    },
                    cookie_val=sf_cookie,
                )

            return {
                "base_url": base,
                "original_payment_id": payment_id,
                "recovered_payment_id": active_pay_id,
                "tx_ref": tx_ref,
                "payment_status": st_final or "UNKNOWN",
                "order_id": order_id,
                "verified_passes": int(pay_ok and h1.status_code == 200) + int(pay_ok and h2.status_code == 200),
                "verified": bool(pay_ok and health_ok),
                "health_checks": [
                    {"pass": 1, "payment_status": p1.get("status"), "health_status_code": h1.status_code},
                    {"pass": 2, "payment_status": p2.get("status"), "health_status_code": h2.status_code},
                ],
                "latency_ms": latency_ms,
                "shopflow_demo_url": f"{base}/payment/demo?sessionId={active_pay_id}",
            }
