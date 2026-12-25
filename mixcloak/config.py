"""Configuration, BNB Chain presets, outbound flow catalog, and startup config logging."""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass, field
from typing import Dict, List, Literal, Optional, Tuple


@dataclass(frozen=True)
class NetworkSpec:
    """Official BNB Chain JSON-RPC network specification."""

    key: str
    name: str
    chain_id: int
    currency_symbol: str
    rpc_urls: Tuple[str, ...]
    explorer_url: str
    is_testnet: bool = False


NETWORKS: Dict[str, NetworkSpec] = {
    "bsc_mainnet": NetworkSpec(
        key="bsc_mainnet",
        name="BNB Smart Chain Mainnet",
        chain_id=56,
        currency_symbol="BNB",
        rpc_urls=(
            "https://bsc-dataseed.bnbchain.org",
            "https://bsc-dataseed-public.bnbchain.org",
            "https://bsc-dataseed.defibit.io",
            "https://bsc-dataseed.ninicoin.io",
        ),
        explorer_url="https://bscscan.com",
        is_testnet=False,
    ),
    "bsc_testnet": NetworkSpec(
        key="bsc_testnet",
        name="BNB Smart Chain Testnet",
        chain_id=97,
        currency_symbol="tBNB",
        rpc_urls=(
            "https://bsc-testnet-dataseed.bnbchain.org",
            "https://bsc-testnet.bnbchain.org",
            "https://bsc-prebsc-dataseed.bnbchain.org",
        ),
        explorer_url="https://testnet.bscscan.com",
        is_testnet=True,
    ),
    "opbnb_mainnet": NetworkSpec(
        key="opbnb_mainnet",
        name="opBNB Mainnet",
        chain_id=204,
        currency_symbol="BNB",
        rpc_urls=(
            "https://opbnb-mainnet-rpc.bnbchain.org",
            "https://opbnb.publicnode.com",
        ),
        explorer_url="https://opbnbscan.com",
        is_testnet=False,
    ),
    "opbnb_testnet": NetworkSpec(
        key="opbnb_testnet",
        name="opBNB Testnet",
        chain_id=5611,
        currency_symbol="tBNB",
        rpc_urls=(
            "https://opbnb-testnet-rpc.bnbchain.org",
            "https://opbnb-testnet.publicnode.com",
        ),
        explorer_url="https://testnet.opbnbscan.com",
        is_testnet=True,
    ),
}

# Verified official BEP-20 contracts on BNB Smart Chain
BEP20_TOKENS: Dict[str, Dict[str, str]] = {
    "bsc_mainnet": {
        "USDT": "0x55d398326f99059fF775485246999027B3197955",
        "WBNB": "0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c",
        "USDC": "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d",
    },
    "bsc_testnet": {
        "WBNB": "0xae13d989daC2f0dEbFf460aC112a837C89BAa7cd",
        "BUSD": "0xeD24FC36d5Ee211Ea25A80239Fb8C4Cfd80f12Ee",
    },
}

DEFAULT_ECHO_SERVICES: Tuple[str, ...] = (
    "https://api.ipify.org",
    "https://icanhazip.com",
    "https://checkip.amazonaws.com",
)

# Authoritative outbound network flow matrix for Routing Report Part 1
DEFAULT_OUTBOUND_FLOWS: Tuple[Dict[str, str], ...] = (
    {
        "flow_id": "bsc_mainnet_rpc",
        "destination": "https://bsc-dataseed.bnbchain.org",
        "host": "bsc-dataseed.bnbchain.org",
        "protocol": "HTTPS (JSON-RPC 2.0)",
        "route": "mixnet",
        "carries_user_identity": "Yes (wallet addresses, balances, signed raw txs)",
        "justification": "All BSC Mainnet wallet & agent queries/broadcasts traverse 3-hop Nym Sphinx mixnet + IPR exit; end-to-end TLS inside smolmix-wasm/SOCKS5h.",
    },
    {
        "flow_id": "bsc_testnet_rpc",
        "destination": "https://bsc-testnet-dataseed.bnbchain.org",
        "host": "bsc-testnet-dataseed.bnbchain.org",
        "protocol": "HTTPS (JSON-RPC 2.0)",
        "route": "mixnet",
        "carries_user_identity": "Yes (testnet addresses, txs, contract reads)",
        "justification": "All BSC Testnet (chainId 97) RPC calls are routed through Nym mixnet with fail-closed BypassGuard.",
    },
    {
        "flow_id": "opbnb_mainnet_rpc",
        "destination": "https://opbnb-mainnet-rpc.bnbchain.org",
        "host": "opbnb-mainnet-rpc.bnbchain.org",
        "protocol": "HTTPS (JSON-RPC 2.0)",
        "route": "mixnet",
        "carries_user_identity": "Yes (L2 addresses, balances, tx broadcasts)",
        "justification": "All opBNB Mainnet (chainId 204) RPC calls are routed through Nym mixnet.",
    },
    {
        "flow_id": "opbnb_testnet_rpc",
        "destination": "https://opbnb-testnet-rpc.bnbchain.org",
        "host": "opbnb-testnet-rpc.bnbchain.org",
        "protocol": "HTTPS (JSON-RPC 2.0)",
        "route": "mixnet",
        "carries_user_identity": "Yes (L2 testnet addresses & calls)",
        "justification": "All opBNB Testnet (chainId 5611) RPC calls are routed through Nym mixnet.",
    },
    {
        "flow_id": "ip_echo_canary_mixnet",
        "destination": "https://api.ipify.org (fallbacks: icanhazip.com, checkip.amazonaws.com)",
        "host": "api.ipify.org",
        "protocol": "HTTPS (GET)",
        "route": "mixnet",
        "carries_user_identity": "No (pre-flight exit IP check only)",
        "justification": "Executed before wallet payloads leave the machine to verify active Nym exit IP differs from clearnet IP.",
    },
    {
        "flow_id": "tunneled_dns",
        "destination": "DoH resolver inside smolmix-wasm / Remote DNS via socks5h://",
        "host": "doh.tunnel.internal",
        "protocol": "DoH over Mixnet / SOCKS5h ATYP=0x03",
        "route": "mixnet",
        "carries_user_identity": "Yes (RPC hostnames queried by wallet)",
        "justification": "DNS resolution for routed RPC hosts is performed inside the tunnel (never local OS DNS) to prevent ISP/resolver correlation.",
    },
    {
        "flow_id": "nym_topology_bootstrap",
        "destination": "https://validator.nymtech.net",
        "host": "validator.nymtech.net",
        "protocol": "HTTPS (REST)",
        "route": "clearnet",
        "carries_user_identity": "No (public network topology only)",
        "justification": "Mandatory Nym bootstrap exception: client must fetch mainnet topology and IPR exit directory before constructing Sphinx packets.",
    },
    {
        "flow_id": "nym_entry_gateway_ws",
        "destination": "wss://<selected-entry-gateway>:9001",
        "host": "*.nym-gateway.dynamic",
        "protocol": "WSS (Sphinx packet transport)",
        "route": "clearnet",
        "carries_user_identity": "No payload/destination visibility",
        "justification": "Mandatory Nym transport exception: carries layered Sphinx packets to the entry gateway. Entry sees source IP but cannot see target RPC host or payload.",
    },
    {
        "flow_id": "benchmark_direct_baseline",
        "destination": "Echo service & BSC/opBNB RPCs (benchmark audit mode ONLY)",
        "host": "baseline-only.disabled-in-runtime",
        "protocol": "HTTPS",
        "route": "clearnet",
        "carries_user_identity": "No (synthetic non-wallet benchmark calls only; disabled in wallet runtime)",
        "justification": "Benchmark-only exception: strictly disabled in normal agent/wallet operation; used exclusively during Routing Report baseline generation.",
    },
)


@dataclass
class MixCloakConfig:
    """Runtime privacy & transport configuration for MixCloak."""

    privacy_enabled: bool = True
    transport_mode: Literal["nym-bridge", "socks5h"] = "nym-bridge"
    bridge_url: str = "http://127.0.0.1:18490"
    bridge_auth_token: Optional[str] = field(
        default_factory=lambda: os.environ.get("MIXCLOAK_BRIDGE_TOKEN") or None
    )
    socks5h_url: str = "socks5h://127.0.0.1:1080"
    fail_closed: bool = True
    require_https: bool = True
    enforce_canary_before_rpc: bool = True
    install_socket_guard: bool = True
    max_concurrency: int = 3
    request_timeout_s: float = 35.0
    clearnet_baseline_ip: str | None = None
    echo_services: Tuple[str, ...] = DEFAULT_ECHO_SERVICES
    routed_hosts: List[str] = field(
        default_factory=lambda: [
            "bsc-dataseed.bnbchain.org",
            "bsc-dataseed-public.bnbchain.org",
            "bsc-dataseed.defibit.io",
            "bsc-dataseed.ninicoin.io",
            "bsc-testnet-dataseed.bnbchain.org",
            "bsc-testnet.bnbchain.org",
            "bsc-prebsc-dataseed.bnbchain.org",
            "opbnb-mainnet-rpc.bnbchain.org",
            "opbnb.publicnode.com",
            "opbnb-testnet-rpc.bnbchain.org",
            "opbnb-testnet.publicnode.com",
        ]
    )
    clearnet_exceptions: List[str] = field(
        default_factory=lambda: [
            "validator.nymtech.net",
            "127.0.0.1",
            "localhost",
        ]
    )
    # Scope compliance guardrails (Nym + BNB Track guidelines)
    allow_mev_swaps: bool = False
    allow_bulk_uploads: bool = False

    def to_audit_dict(self) -> Dict[str, object]:
        return {
            "privacy_enabled": self.privacy_enabled,
            "transport_mode": self.transport_mode,
            "endpoint": self.bridge_url if self.transport_mode == "nym-bridge" else self.socks5h_url,
            "failure_policy": "fail-closed" if self.fail_closed else "fail-open",
            "require_https": self.require_https,
            "enforce_canary_before_rpc": self.enforce_canary_before_rpc,
            "install_socket_guard": self.install_socket_guard,
            "bridge_auth_configured": bool(self.bridge_auth_token),
            "max_concurrency": self.max_concurrency,
            "request_timeout_s": self.request_timeout_s,
            "routed_hosts_count": len(self.routed_hosts),
            "routed_hosts": list(self.routed_hosts),
            "clearnet_exceptions": list(self.clearnet_exceptions),
            "scope_compliance": {
                "mev_swaps_blocked": not self.allow_mev_swaps,
                "bulk_uploads_blocked": not self.allow_bulk_uploads,
            },
        }


def log_startup_config(config: MixCloakConfig, logger: logging.Logger | None = None) -> str:
    """Unconditionally log resolved MixCloak routing config at startup.

    Per Nym's official integrating guide, logging must NEVER be gated on
    `privacy_enabled`, otherwise "switched off" and "never ran" produce identical
    silence during incident audits.
    """
    payload = json.dumps(config.to_audit_dict(), sort_keys=True)
    msg = f"[MixCloak][STARTUP_CONFIG] {payload}"
    target = logger or logging.getLogger("mixcloak")
    target.info(msg)
    return msg
