"""BypassGuard — Automated detection & fail-closed prevention of Nym mixnet bypasses.

Implements all three verification pillars from Nym's Routing Report specification:
1. Detection: Python socket.getaddrinfo + socket.create_connection audit hook
   that traps direct clearnet resolution or TCP attempts to routed BNB hosts.
2. Positive Proof: Pre-flight IP echo canary verification confirming the mixnet
   exit IP differs from any known clearnet baseline IP and is a valid IP address.
3. Enforcement: Fail-closed URL/proxy validation rejecting local-DNS `socks5://`
   proxies, plaintext `http://` exits, and undeclared clearnet fallbacks.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Set
from urllib.parse import urlparse

from mixcloak.config import DEFAULT_OUTBOUND_FLOWS

logger = logging.getLogger("mixcloak.bypass_guard")


class MixCloakError(Exception):
    """Base error for all MixCloak privacy & transport failures."""


class MixnetBypassError(MixCloakError):
    """Raised when traffic attempts to bypass the Nym mixnet or exits on clearnet IP."""


class DnsLeakError(MixnetBypassError):
    """Raised when local OS DNS resolution is attempted for a mixnet-routed host."""


class PlaintextExitError(MixCloakError):
    """Raised when unencrypted http:// traffic attempts to exit a Nym gateway."""


class MixnetUnavailableError(MixCloakError):
    """Raised fail-closed when the Nym mixnet proxy/bridge is unreachable."""


@dataclass(frozen=True)
class RoutePolicy:
    """Declarative routing policy enforced by BypassGuard."""

    routed_hosts: Set[str]
    clearnet_exceptions: Set[str]
    fail_closed: bool = True
    require_https: bool = True
    privacy_enabled: bool = True

    def is_routed_host(self, host: str) -> bool:
        normalized = host.strip().lower().rstrip(".")
        return normalized in {h.lower() for h in self.routed_hosts}

    def is_allowed_clearnet(self, host: str) -> bool:
        normalized = host.strip().lower().rstrip(".")
        return normalized in {h.lower() for h in self.clearnet_exceptions}


@dataclass(frozen=True)
class FlowEntry:
    """Single declared outbound network flow in the MixCloak audit manifest."""

    flow_id: str
    destination: str
    host: str
    protocol: str
    route: str  # "mixnet" or "clearnet"
    carries_user_identity: str
    justification: str


class FlowRegistry:
    """Tracks declared outbound flows and detects undeclared runtime egress."""

    def __init__(self, entries: Optional[Iterable[Dict[str, str]]] = None) -> None:
        raw = DEFAULT_OUTBOUND_FLOWS if entries is None else entries
        self._flows: Dict[str, FlowEntry] = {}
        for item in raw:
            entry = FlowEntry(**item)
            self._flows[entry.flow_id] = entry
        self._observed: List[Dict[str, Any]] = []

    @property
    def flows(self) -> List[FlowEntry]:
        return list(self._flows.values())

    def record_observation(self, host: str, route: str, method: str = "POST") -> None:
        self._observed.append(
            {
                "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "host": host.lower(),
                "route": route,
                "method": method,
            }
        )

    def declared_hosts(self, route: Optional[str] = None) -> Set[str]:
        return {
            f.host.lower()
            for f in self._flows.values()
            if (route is None or f.route == route) and not f.host.startswith("*")
        }

    def audit_undeclared_flows(self) -> List[Dict[str, Any]]:
        """Return any observed runtime host not declared in the flow manifest."""
        allowed = self.declared_hosts()
        return [obs for obs in self._observed if obs["host"] not in allowed]

    def summary(self) -> Dict[str, Any]:
        mixnet_flows = [f for f in self._flows.values() if f.route == "mixnet"]
        clearnet_flows = [f for f in self._flows.values() if f.route == "clearnet"]
        return {
            "total_declared_flows": len(self._flows),
            "mixnet_flows": len(mixnet_flows),
            "clearnet_exceptions": len(clearnet_flows),
            "all_clearnet_justified": all(bool(f.justification.strip()) for f in clearnet_flows),
            "observed_requests": len(self._observed),
            "undeclared_observed": self.audit_undeclared_flows(),
        }


def validate_proxy_url(proxy_url: str, mode: str) -> str:
    """Strictly validate proxy/bridge URL to prevent DNS leaks or clearnet proxies."""
    parsed = urlparse(proxy_url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()

    if mode == "socks5h":
        if scheme == "socks5":
            raise DnsLeakError(
                f"Rejected '{proxy_url}': plain 'socks5://' resolves DNS locally and leaks "
                "RPC hostnames to your ISP. Use 'socks5h://' to enforce remote DNS inside Nym."
            )
        if scheme != "socks5h":
            raise MixnetBypassError(
                f"Rejected '{proxy_url}': socks5h mode requires 'socks5h://' scheme, got '{scheme}://'."
            )
        if not parsed.port:
            raise MixnetBypassError(f"Rejected '{proxy_url}': missing explicit proxy port.")
        return proxy_url

    if mode == "nym-bridge":
        if scheme != "http":
            raise MixnetBypassError(
                f"Rejected bridge URL '{proxy_url}': local Nym mix-fetch bridge must use loopback http://."
            )
        if host not in {"127.0.0.1", "localhost", "::1"}:
            raise MixnetBypassError(
                f"Rejected non-loopback bridge host '{host}': bridge must stay on localhost."
            )
        if not parsed.port:
            raise MixnetBypassError(f"Rejected bridge URL '{proxy_url}': missing explicit port.")
        return proxy_url.rstrip("/")

    raise MixnetBypassError(f"Unsupported transport mode: {mode!r}")


def validate_destination_url(url: str, require_https: bool = True) -> str:
    """Validate outbound destination URL against plaintext exit exposure & SSRF."""
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()

    if not host:
        raise MixCloakError(f"Invalid destination URL (missing hostname): {url!r}")

    if require_https and scheme != "https":
        raise PlaintextExitError(
            f"Blocked non-HTTPS destination '{url}': Nym exit gateways (IPR/NR) can read "
            "plain HTTP payloads in cleartext. HTTPS is mandatory for end-to-end TLS."
        )

    # Prevent accidental loopback / link-local metadata requests through remote exit
    if host in {"localhost", "127.0.0.1", "::1"}:
        raise MixnetBypassError(f"Blocked loopback destination '{url}' over remote mixnet.")
    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            raise MixnetBypassError(
                f"Blocked non-public IP destination '{url}' over Nym exit gateway."
            )
    except ValueError:
        pass  # Normal domain name

    return url


def is_valid_ip_address(raw_ip: str) -> bool:
    """Strictly validate an IP echo response (reject HTML/error pages)."""
    try:
        ipaddress.ip_address(raw_ip.strip())
        return True
    except ValueError:
        return False


@dataclass
class BypassEvent:
    """Recorded bypass detection / block event."""

    ts_utc: str
    layer: str
    host: str
    port: Any
    action: str  # "blocked" or "logged"
    reason: str


class SocketLeakGuard:
    """Runtime Python socket + DNS leak detector & fail-closed blocker.

    Wraps `socket.getaddrinfo` and `socket.create_connection` so that any direct
    DNS query or TCP socket attempt to a mixnet-routed host (e.g., an accidental
    `requests.post('https://bsc-dataseed.bnbchain.org')` without StrictMixnetTransport)
    is caught immediately, logged unconditionally, and blocked when fail_closed=True.
    """

    _lock = threading.RLock()

    def __init__(
        self,
        policy: RoutePolicy,
        on_event: Optional[Callable[[BypassEvent], None]] = None,
    ) -> None:
        self.policy = policy
        self.on_event = on_event
        self.events: List[BypassEvent] = []
        self._installed = False
        self._orig_getaddrinfo: Any = None
        self._orig_create_connection: Any = None

    def _record(self, layer: str, host: str, port: Any, reason: str) -> None:
        action = "blocked" if self.policy.fail_closed else "logged"
        ev = BypassEvent(
            ts_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            layer=layer,
            host=str(host),
            port=port,
            action=action,
            reason=reason,
        )
        self.events.append(ev)
        # Log unconditionally even if privacy_enabled is False (Nym best practice)
        logger.error(
            "[MixCloak][BYPASS_GUARD] layer=%s action=%s host=%s port=%s reason=%s",
            layer,
            action,
            host,
            port,
            reason,
        )
        if self.on_event:
            self.on_event(ev)

    def install(self) -> "SocketLeakGuard":
        with self._lock:
            if self._installed:
                return self
            self._orig_getaddrinfo = socket.getaddrinfo
            self._orig_create_connection = socket.create_connection
            guard = self

            def guarded_getaddrinfo(host, port, *args, **kwargs):
                host_str = host.decode() if isinstance(host, bytes) else str(host or "")
                if guard.policy.is_routed_host(host_str):
                    reason = (
                        f"Direct OS DNS lookup to routed BNB host '{host_str}' detected; "
                        "DNS must stay inside Nym tunnel (DoH / socks5h)."
                    )
                    guard._record("socket.getaddrinfo", host_str, port, reason)
                    if guard.policy.fail_closed:
                        raise DnsLeakError(reason)
                return guard._orig_getaddrinfo(host, port, *args, **kwargs)

            def guarded_create_connection(address, *args, **kwargs):
                host_str = str(address[0]) if address else ""
                port_val = address[1] if len(address) > 1 else None
                if guard.policy.is_routed_host(host_str):
                    reason = (
                        f"Direct clearnet TCP connection attempt to routed host '{host_str}:{port_val}' "
                        "bypassing Nym mixnet."
                    )
                    guard._record("socket.create_connection", host_str, port_val, reason)
                    if guard.policy.fail_closed:
                        raise MixnetBypassError(reason)
                return guard._orig_create_connection(address, *args, **kwargs)

            socket.getaddrinfo = guarded_getaddrinfo  # type: ignore[assignment]
            socket.create_connection = guarded_create_connection  # type: ignore[assignment]
            self._installed = True
            return self

    def uninstall(self) -> None:
        with self._lock:
            if not self._installed:
                return
            if self._orig_getaddrinfo is not None:
                socket.getaddrinfo = self._orig_getaddrinfo
            if self._orig_create_connection is not None:
                socket.create_connection = self._orig_create_connection
            self._installed = False

    def __enter__(self) -> "SocketLeakGuard":
        return self.install()

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.uninstall()


class BypassGuard:
    """High-level coordinator for MixCloak bypass detection, canary proof, and enforcement."""

    def __init__(
        self,
        policy: RoutePolicy,
        clearnet_baseline_ip: Optional[str] = None,
        flow_registry: Optional[FlowRegistry] = None,
    ) -> None:
        self.policy = policy
        self.clearnet_baseline_ip = clearnet_baseline_ip.strip() if clearnet_baseline_ip else None
        self.flow_registry = flow_registry or FlowRegistry()
        self.socket_guard = SocketLeakGuard(policy)
        self.verified_exit_ip: Optional[str] = None
        self.canary_verified_at: Optional[float] = None
        self.canary_echo_service: Optional[str] = None
        self.violations: List[BypassEvent] = []

    def check_destination(self, url: str) -> str:
        return validate_destination_url(url, require_https=self.policy.require_https)

    def verify_canary_ip(self, exit_ip: str, echo_service: str) -> Dict[str, Any]:
        """Verify mixnet exit IP is valid and strictly distinct from clearnet baseline IP."""
        cleaned = exit_ip.strip()
        if not is_valid_ip_address(cleaned):
            raise MixnetBypassError(
                f"Invalid IP echo response from {echo_service}: {cleaned[:80]!r}"
            )

        if self.clearnet_baseline_ip and cleaned == self.clearnet_baseline_ip:
            ev = BypassEvent(
                ts_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                layer="ip_canary",
                host=echo_service,
                port=443,
                action="blocked",
                reason=(
                    f"CRITICAL BYPASS: Mixnet exit IP ({cleaned}) matches clearnet baseline IP! "
                    "Traffic is leaking directly to clearnet; blocking all wallet RPCs."
                ),
            )
            self.violations.append(ev)
            logger.error("[MixCloak][CANARY_TRIPWIRE] %s", ev.reason)
            raise MixnetBypassError(ev.reason)

        self.verified_exit_ip = cleaned
        self.canary_verified_at = time.time()
        self.canary_echo_service = echo_service
        return {
            "verified": True,
            "mixnet_exit_ip": cleaned,
            "echo_service": echo_service,
            "distinct_from_clearnet": (
                cleaned != self.clearnet_baseline_ip if self.clearnet_baseline_ip else None
            ),
        }

    def assert_canary_ready(self) -> None:
        if not self.verified_exit_ip:
            raise MixnetBypassError(
                "Pre-flight Nym IP canary has not been verified yet. Refusing to send "
                "wallet/RPC payloads before confirming mixnet exit isolation."
            )

    def audit_report(self) -> Dict[str, Any]:
        return {
            "fail_closed": self.policy.fail_closed,
            "require_https": self.policy.require_https,
            "verified_exit_ip": self.verified_exit_ip,
            "canary_echo_service": self.canary_echo_service,
            "socket_guard_events": [e.__dict__ for e in self.socket_guard.events],
            "canary_violations": [e.__dict__ for e in self.violations],
            "flow_registry": self.flow_registry.summary(),
            "status": (
                "PASS"
                if (len(self.socket_guard.events) == 0 and len(self.violations) == 0)
                else "VIOLATIONS_DETECTED"
            ),
        }
