"""StrictMixnetTransport — Fail-closed HTTPS transport over the Nym mixnet.

Supports two official Nym routing backends:
1. `nym-bridge` (primary): Localhost bridge (`node_client/mixcloak_bridge.mjs`)
   backed by `@nymproject/mix-fetch` (smolmix-wasm + 3-hop Sphinx + IPR exit)
   with live Node.js `net.client.socket` + `undici:request:create` monitoring.
2. `socks5h`: Standalone Rust `nym-socks5-client` using `socks5h://` so DNS
   resolution always occurs remotely inside the Nym mixnet, never locally.

Zero silent clearnet fallback: if the tunnel is down, misconfigured, or exits
on the clearnet IP, every RPC call fails closed with an explicit exception.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import requests

from mixcloak.bypass_guard import (
    BypassGuard,
    FlowRegistry,
    MixCloakError,
    MixnetBypassError,
    MixnetUnavailableError,
    PlaintextExitError,
    RoutePolicy,
    validate_destination_url,
    validate_proxy_url,
)
from mixcloak.config import MixCloakConfig, log_startup_config

logger = logging.getLogger("mixcloak.transport")


@dataclass(frozen=True)
class TransportResponse:
    """Normalized HTTP response returned by StrictMixnetTransport."""

    status_code: int
    text: str
    headers: Dict[str, str]
    latency_ms: float
    route: str
    exit_ip: Optional[str] = None

    def json(self) -> Any:
        import json as _json

        return _json.loads(self.text)


class StrictMixnetTransport:
    """Fail-closed HTTPS-over-Nym transport with pre-flight IP canary & audit log."""

    def __init__(
        self,
        config: Optional[MixCloakConfig] = None,
        bypass_guard: Optional[BypassGuard] = None,
        session: Optional[requests.Session] = None,
    ) -> None:
        self.config = config or MixCloakConfig()
        # Unconditionally log resolved configuration even when privacy_enabled=False
        self.startup_log_line = log_startup_config(self.config, logger)

        if not self.config.privacy_enabled:
            raise MixnetBypassError(
                "StrictMixnetTransport refuses to initialize with privacy_enabled=False. "
                "Fail-closed mode prohibits clearnet transport instantiation."
            )

        endpoint = (
            self.config.bridge_url
            if self.config.transport_mode == "nym-bridge"
            else self.config.socks5h_url
        )
        self.validated_endpoint = validate_proxy_url(endpoint, self.config.transport_mode)

        policy = RoutePolicy(
            routed_hosts=set(self.config.routed_hosts),
            clearnet_exceptions=set(self.config.clearnet_exceptions),
            fail_closed=self.config.fail_closed,
            require_https=self.config.require_https,
            privacy_enabled=self.config.privacy_enabled,
        )
        self.bypass_guard = bypass_guard or BypassGuard(
            policy=policy,
            clearnet_baseline_ip=self.config.clearnet_baseline_ip,
            flow_registry=FlowRegistry(),
        )
        self._owns_socket_guard = False
        if self.config.install_socket_guard and not self.bypass_guard.socket_guard._installed:
            self.bypass_guard.socket_guard.install()
            self._owns_socket_guard = True

        # Dedicated session with trust_env=False so OS/env proxies can NEVER hijack traffic
        self._session = session or requests.Session()
        self._session.trust_env = False
        self._semaphore = threading.BoundedSemaphore(max(1, self.config.max_concurrency))
        self.audit_log: List[Dict[str, Any]] = []

    def _reject_redirect_response(self, source_url: str, status_code: int, headers: Dict[str, str]) -> None:
        if 300 <= status_code < 400:
            loc = ""
            for k, v in headers.items():
                if k.lower() == "location":
                    loc = str(v).strip()
                    break
            resolved = urljoin(source_url, loc) if loc else "<missing Location>"
            if loc:
                # Raise PlaintextExitError specifically if redirect downgrades HTTPS -> HTTP
                validate_destination_url(resolved, require_https=self.config.require_https)
            raise MixnetBypassError(
                f"Blocked unexpected HTTP {status_code} redirect from '{source_url}' to '{resolved}' "
                "to prevent redirect-based downgrade or destination spoofing."
            )

    def _raw_mixnet_request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
        timeout_s: Optional[float] = None,
    ) -> TransportResponse:
        validate_destination_url(url, require_https=self.config.require_https)
        req_timeout = timeout_s or self.config.request_timeout_s
        req_headers = dict(headers or {})
        req_headers.setdefault("Accept", "application/json")

        t0 = time.perf_counter()
        with self._semaphore:
            try:
                if self.config.transport_mode == "nym-bridge":
                    bridge_payload = {
                        "url": url,
                        "method": method.upper(),
                        "headers": req_headers,
                        "body": body,
                        "timeout_ms": int(req_timeout * 1000),
                    }
                    bridge_headers: Dict[str, str] = {"Content-Type": "application/json"}
                    if self.config.bridge_auth_token:
                        bridge_headers["Authorization"] = f"Bearer {self.config.bridge_auth_token}"
                    resp = self._session.post(
                        f"{self.validated_endpoint}/mixfetch",
                        json=bridge_payload,
                        headers=bridge_headers,
                        timeout=req_timeout + 5.0,
                        allow_redirects=False,
                    )
                    latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                    if resp.status_code in (401, 403):
                        raise MixnetBypassError(
                            f"Nym mix-fetch bridge rejected request (HTTP {resp.status_code}): {resp.text[:240]}"
                        )
                    if resp.status_code >= 500:
                        raise MixnetUnavailableError(
                            f"Nym mix-fetch bridge returned HTTP {resp.status_code}: {resp.text[:240]}"
                        )
                    envelope = resp.json()
                    if not envelope.get("ok", False):
                        err_msg = envelope.get("error", "Unknown bridge failure")
                        if envelope.get("bypass_detected"):
                            raise MixnetBypassError(f"Bridge bypass tripwire triggered: {err_msg}")
                        if envelope.get("plaintext_blocked"):
                            raise PlaintextExitError(f"Bridge HTTPS guard blocked request: {err_msg}")
                        raise MixnetUnavailableError(f"Nym mix-fetch error: {err_msg}")
                    res_headers = dict(envelope.get("headers", {}))
                    res_status = int(envelope["status"])
                    self._reject_redirect_response(url, res_status, res_headers)
                    result = TransportResponse(
                        status_code=res_status,
                        text=str(envelope.get("body", "")),
                        headers=res_headers,
                        latency_ms=latency_ms,
                        route="mixnet:nym-bridge",
                        exit_ip=envelope.get("exit_ip") or self.bypass_guard.verified_exit_ip,
                    )
                else:
                    # socks5h:// remote-DNS-only via nym-socks5-client (HTTPS-only when require_https=True; no auto-redirects)
                    proxies: Dict[str, str] = {"https": self.validated_endpoint}
                    if not self.config.require_https:
                        proxies["http"] = self.validated_endpoint
                    resp = self._session.request(
                        method=method.upper(),
                        url=url,
                        headers=req_headers,
                        data=body,
                        proxies=proxies,
                        timeout=req_timeout,
                        allow_redirects=False,
                    )
                    latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                    res_headers = dict(resp.headers)
                    self._reject_redirect_response(url, resp.status_code, res_headers)
                    result = TransportResponse(
                        status_code=resp.status_code,
                        text=resp.text,
                        headers=res_headers,
                        latency_ms=latency_ms,
                        route="mixnet:socks5h",
                        exit_ip=self.bypass_guard.verified_exit_ip,
                    )
            except (MixCloakError,):
                raise
            except requests.RequestException as exc:
                # FAIL-CLOSED: never fall back to clearnet!
                raise MixnetUnavailableError(
                    f"Fail-closed: Nym mixnet transport ({self.config.transport_mode}) failed for "
                    f"{url} — refusing clearnet fallback. Underlying error: {exc}"
                ) from exc

        host = urlparse(url).hostname or url
        self.bypass_guard.flow_registry.record_observation(host, route="mixnet", method=method.upper())
        self.audit_log.append(
            {
                "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "method": method.upper(),
                "host": host,
                "status_code": result.status_code,
                "latency_ms": result.latency_ms,
                "route": result.route,
                "exit_ip": result.exit_ip,
            }
        )
        return result

    def verify_canary(self) -> Dict[str, Any]:
        """Run pre-flight source-IP canary check through the Nym mixnet."""
        last_err: Optional[Exception] = None
        for echo_url in self.config.echo_services:
            try:
                resp = self._raw_mixnet_request(
                    "GET",
                    echo_url,
                    headers={"Accept": "text/plain"},
                    timeout_s=self.config.request_timeout_s,
                )
                if resp.status_code != 200:
                    continue
                return self.bypass_guard.verify_canary_ip(resp.text.strip(), echo_url)
            except MixnetBypassError:
                raise
            except Exception as exc:
                last_err = exc
        raise MixnetUnavailableError(
            f"Pre-flight Nym IP canary failed across all echo services: {last_err}"
        )

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
        timeout_s: Optional[float] = None,
        skip_canary_check: bool = False,
    ) -> TransportResponse:
        """Issue an HTTPS request strictly over Nym mixnet after canary verification."""
        if self.config.enforce_canary_before_rpc and not skip_canary_check:
            if not self.bypass_guard.verified_exit_ip:
                self.verify_canary()
            self.bypass_guard.assert_canary_ready()

        return self._raw_mixnet_request(
            method,
            url,
            headers=headers,
            body=body,
            timeout_s=timeout_s,
        )

    def post_json(
        self,
        url: str,
        payload: Dict[str, Any],
        *,
        headers: Optional[Dict[str, str]] = None,
        timeout_s: Optional[float] = None,
    ) -> TransportResponse:
        import json as _json

        merged = {"Content-Type": "application/json", "Accept": "application/json"}
        if headers:
            merged.update(headers)
        return self.request(
            "POST",
            url,
            headers=merged,
            body=_json.dumps(payload),
            timeout_s=timeout_s,
        )

    def close(self) -> None:
        if self._owns_socket_guard:
            self.bypass_guard.socket_guard.uninstall()
            self._owns_socket_guard = False
        self._session.close()

    def __enter__(self) -> "StrictMixnetTransport":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()
