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
import re
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Set
from urllib.parse import urlparse

from mixcloak.config import DEFAULT_ECHO_SERVICES, DEFAULT_OUTBOUND_FLOWS, NETWORKS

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
        if not normalized:
            return False
        if self.is_allowed_clearnet(normalized):
            return False
        routed_lower = {h.lower().rstrip(".") for h in self.routed_hosts}
        if normalized in routed_lower:
            return True
        # Guard all official *.bnbchain.org RPC shards (e.g. bsc-dataseed1.bnbchain.org)
        if normalized == "bnbchain.org" or normalized.endswith(".bnbchain.org"):
            return True
        return False

    def is_allowed_clearnet(self, host: str) -> bool:
        normalized = host.strip().lower().rstrip(".")
        return normalized in {h.lower().rstrip(".") for h in self.clearnet_exceptions}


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
    """Tracks declared outbound flows and detects undeclared or misrouted runtime egress."""

    def __init__(self, entries: Optional[Iterable[Dict[str, str]]] = None) -> None:
        raw = DEFAULT_OUTBOUND_FLOWS if entries is None else entries
        self._flows: Dict[str, FlowEntry] = {}
        self._host_routes: Dict[str, Set[str]] = {}
        for item in raw:
            entry = FlowEntry(**item)
            self._flows[entry.flow_id] = entry
            host_norm = entry.host.lower().rstrip(".")
            if not host_norm.startswith("*"):
                self._host_routes.setdefault(host_norm, set()).add(entry.route)

        # Include official configured fallback RPC hosts & fallback canary echo hosts on mixnet
        if entries is None:
            for net in NETWORKS.values():
                for rpc_url in net.rpc_urls:
                    h = (urlparse(rpc_url).hostname or "").lower().rstrip(".")
                    if h:
                        self._host_routes.setdefault(h, set()).add("mixnet")
            for echo_url in DEFAULT_ECHO_SERVICES:
                h = (urlparse(echo_url).hostname or "").lower().rstrip(".")
                if h:
                    self._host_routes.setdefault(h, set()).add("mixnet")

        self._observed: List[Dict[str, Any]] = []

    @property
    def flows(self) -> List[FlowEntry]:
        return list(self._flows.values())

    def record_observation(self, host: str, route: str, method: str = "POST") -> None:
        self._observed.append(
            {
                "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "host": host.strip().lower().rstrip("."),
                "route": route.strip().lower(),
                "method": method,
            }
        )

    def declared_hosts(self, route: Optional[str] = None) -> Set[str]:
        return {
            host
            for host, routes in self._host_routes.items()
            if route is None or route in routes
        }

    def audit_undeclared_flows(self) -> List[Dict[str, Any]]:
        """Return any observed runtime host that is undeclared OR observed on an unauthorized route."""
        violations: List[Dict[str, Any]] = []
        for obs in self._observed:
            allowed_routes = self._host_routes.get(obs["host"])
            if not allowed_routes or obs["route"] not in allowed_routes:
                violations.append(obs)
        return violations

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


_LOOPBACK_PROXY_HOSTS = {"127.0.0.1", "localhost", "::1"}
_NON_CANONICAL_IPV4_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)$", re.IGNORECASE)


def _assert_global_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, url: str) -> None:
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    target = mapped if mapped is not None else ip_obj
    if (
        not target.is_global
        or target.is_private
        or target.is_loopback
        or target.is_link_local
        or target.is_multicast
        or target.is_reserved
        or target.is_unspecified
    ):
        raise MixnetBypassError(
            f"Blocked non-public IP destination '{url}' ({ip_obj}) over Nym exit gateway."
        )


def validate_proxy_url(proxy_url: str, mode: str) -> str:
    """Strictly validate proxy/bridge URL to prevent DNS leaks or clearnet proxies."""
    parsed = urlparse(proxy_url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")

    if parsed.username or parsed.password:
        raise MixnetBypassError("Rejected proxy URL containing embedded credentials.")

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
        if host not in _LOOPBACK_PROXY_HOSTS:
            raise MixnetBypassError(
                f"Rejected non-loopback SOCKS5h host '{host}': local nym-socks5-client must run on loopback."
            )
        if not parsed.port:
            raise MixnetBypassError(f"Rejected '{proxy_url}': missing explicit proxy port.")
        return proxy_url.rstrip("/")

    if mode == "nym-bridge":
        if scheme != "http":
            raise MixnetBypassError(
                f"Rejected bridge URL '{proxy_url}': local Nym mix-fetch bridge must use loopback http://."
            )
        if host not in _LOOPBACK_PROXY_HOSTS:
            raise MixnetBypassError(
                f"Rejected non-loopback bridge host '{host}': bridge must stay on localhost."
            )
        if not parsed.port:
            raise MixnetBypassError(f"Rejected bridge URL '{proxy_url}': missing explicit port.")
        return proxy_url.rstrip("/")

    raise MixnetBypassError(f"Unsupported transport mode: {mode!r}")


def validate_destination_url(url: str, require_https: bool = True) -> str:
    """Validate outbound destination URL against plaintext exit exposure & parser-differential SSRF."""
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    raw_host = (parsed.hostname or "").strip().lower()
    host = raw_host.rstrip(".")

    if not host:
        raise MixCloakError(f"Invalid destination URL (missing hostname): {url!r}")

    if parsed.username or parsed.password:
        raise MixnetBypassError(f"Blocked destination URL with embedded credentials: {url!r}")

    if require_https and scheme != "https":
        raise PlaintextExitError(
            f"Blocked non-HTTPS destination '{url}': Nym exit gateways (IPR/NR) can read "
            "plain HTTP payloads in cleartext. HTTPS is mandatory for end-to-end TLS."
        )

    # Block loopback, RFC 6761 .localhost, mDNS .local, and internal pseudo-TLDs
    if (
        host in {"localhost", "127.0.0.1", "::1"}
        or host.endswith(".localhost")
        or host.endswith(".local")
        or host.endswith(".internal")
    ):
        raise MixnetBypassError(f"Blocked loopback/local destination '{url}' over remote mixnet.")

    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        # Block non-canonical integer/hex/octal IPv4 encodings (e.g. https://2130706433, https://0x7f000001, https://0177.0.0.1)
        # that Python ipaddress rejects as non-IPs while WHATWG URL / inet_aton normalize to 127.0.0.1.
        labels = host.split(".")
        if all(_NON_CANONICAL_IPV4_LABEL_RE.match(lbl) for lbl in labels):
            raise MixnetBypassError(
                f"Blocked non-canonical numeric/hex/octal IP destination '{url}' (parser-differential SSRF guard)."
            )
    else:
        _assert_global_public_ip(ip_obj, url)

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


_STDLIB_GETADDRINFO = socket.getaddrinfo
_STDLIB_GETHOSTBYNAME = socket.gethostbyname
_STDLIB_GETHOSTBYNAME_EX = socket.gethostbyname_ex
_STDLIB_CREATE_CONNECTION = socket.create_connection


class SocketLeakGuard:
    """Runtime Python socket + DNS leak detector & fail-closed blocker.

    Wraps `socket.getaddrinfo`, `socket.gethostbyname`, `socket.gethostbyname_ex`,
    and `socket.create_connection` using a thread-safe active-guard stack so that any
    direct DNS query or TCP socket attempt to a mixnet-routed host is caught
    immediately, logged unconditionally, and blocked when fail_closed=True.
    """

    _lock = threading.RLock()
    _active_stack: List["SocketLeakGuard"] = []

    def __init__(
        self,
        policy: RoutePolicy,
        on_event: Optional[Callable[[BypassEvent], None]] = None,
    ) -> None:
        self.policy = policy
        self.on_event = on_event
        self.events: List[BypassEvent] = []
        self._installed = False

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

    @classmethod
    def _current_guard(cls) -> Optional["SocketLeakGuard"]:
        with cls._lock:
            return cls._active_stack[-1] if cls._active_stack else None

    @classmethod
    def _install_hooks(cls) -> None:
        def _check_dns_host(layer: str, host: Any, port: Any = None) -> None:
            guard = cls._current_guard()
            if guard is None:
                return
            host_str = host.decode() if isinstance(host, bytes) else str(host or "")
            if guard.policy.is_routed_host(host_str):
                reason = (
                    f"Direct OS DNS lookup ({layer}) to routed BNB host '{host_str}' detected; "
                    "DNS must stay inside Nym tunnel (DoH / socks5h)."
                )
                guard._record(layer, host_str, port, reason)
                if guard.policy.fail_closed:
                    raise DnsLeakError(reason)

        def guarded_getaddrinfo(host, port, *args, **kwargs):
            _check_dns_host("socket.getaddrinfo", host, port)
            return _STDLIB_GETADDRINFO(host, port, *args, **kwargs)

        def guarded_gethostbyname(hostname):
            _check_dns_host("socket.gethostbyname", hostname, None)
            return _STDLIB_GETHOSTBYNAME(hostname)

        def guarded_gethostbyname_ex(hostname):
            _check_dns_host("socket.gethostbyname_ex", hostname, None)
            return _STDLIB_GETHOSTBYNAME_EX(hostname)

        def guarded_create_connection(address, *args, **kwargs):
            guard = cls._current_guard()
            if guard is not None:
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
            return _STDLIB_CREATE_CONNECTION(address, *args, **kwargs)

        socket.getaddrinfo = guarded_getaddrinfo  # type: ignore[assignment]
        socket.gethostbyname = guarded_gethostbyname  # type: ignore[assignment]
        socket.gethostbyname_ex = guarded_gethostbyname_ex  # type: ignore[assignment]
        socket.create_connection = guarded_create_connection  # type: ignore[assignment]

    @classmethod
    def _restore_hooks(cls) -> None:
        socket.getaddrinfo = _STDLIB_GETADDRINFO
        socket.gethostbyname = _STDLIB_GETHOSTBYNAME
        socket.gethostbyname_ex = _STDLIB_GETHOSTBYNAME_EX
        socket.create_connection = _STDLIB_CREATE_CONNECTION

    def install(self) -> "SocketLeakGuard":
        with self._lock:
            if self._installed:
                return self
            if not self._active_stack:
                self._install_hooks()
            self._active_stack.append(self)
            self._installed = True
            return self

    def uninstall(self) -> None:
        with self._lock:
            if not self._installed:
                return
            if self in self._active_stack:
                self._active_stack.remove(self)
            if not self._active_stack:
                self._restore_hooks()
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
        flow_summary = self.flow_registry.summary()
        return {
            "fail_closed": self.policy.fail_closed,
            "require_https": self.policy.require_https,
            "verified_exit_ip": self.verified_exit_ip,
            "canary_echo_service": self.canary_echo_service,
            "socket_guard_events": [e.__dict__ for e in self.socket_guard.events],
            "canary_violations": [e.__dict__ for e in self.violations],
            "flow_registry": flow_summary,
            "status": (
                "PASS"
                if (
                    len(self.socket_guard.events) == 0
                    and len(self.violations) == 0
                    and len(flow_summary["undeclared_observed"]) == 0
                )
                else "VIOLATIONS_DETECTED"
            ),
        }
