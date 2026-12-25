"""Command-line interface for MixCloak BNB Privacy Agent & Routing Auditor."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import List, Optional

from mixcloak.benchmark import generate_routing_report, load_benchmark_proof
from mixcloak.bnb_agent import BNBPrivacyAgent
from mixcloak.bypass_guard import (
    BypassGuard,
    DnsLeakError,
    MixnetBypassError,
    RoutePolicy,
    SocketLeakGuard,
    validate_proxy_url,
)
from mixcloak.config import NETWORKS, MixCloakConfig, log_startup_config
from mixcloak.crypto_eip155 import BEP20ABI, EIP155Signer
from mixcloak.transport import StrictMixnetTransport


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mixcloak",
        description="MixCloak — Nym Mixnet Privacy Shield for BNB Chain Wallets, dApps & Agents",
    )
    parser.add_argument("--mode", choices=["nym-bridge", "socks5h"], default="nym-bridge")
    parser.add_argument("--bridge-url", default="http://127.0.0.1:18490")
    parser.add_argument("--socks5h-url", default="socks5h://127.0.0.1:1080")
    parser.add_argument("--network", choices=list(NETWORKS.keys()), default="bsc_mainnet")
    parser.add_argument("--verbose", action="store_true")

    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("audit", help="Print startup config, declared flow table, and proof summary")

    p_query = sub.add_parser("query", help="Query live BNB Chain state via Nym mixnet")
    p_query.add_argument("--address", help="Optional BNB address to inspect balance & nonce")

    p_bep20 = sub.add_parser("bep20", help="Inspect BEP-20 token via Nym mixnet")
    p_bep20.add_argument("--token", default="USDT", help="Token symbol preset or 0x contract")
    p_bep20.add_argument("--holder", help="Optional holder address for balanceOf()")

    p_sign = sub.add_parser("sign-tx", help="Sign an EIP-155 BNB tx 100% locally offline")
    p_sign.add_argument("--private-key", required=True, help="32-byte hex private key (test key only)")
    p_sign.add_argument("--to", required=True, help="Recipient 0x address")
    p_sign.add_argument("--value-wei", type=int, default=0)
    p_sign.add_argument("--nonce", type=int, default=0)
    p_sign.add_argument("--gas-price", type=int, default=1_000_000_000)
    p_sign.add_argument("--gas-limit", type=int, default=21_000)
    p_sign.add_argument("--data", default="0x")

    sub.add_parser("bypass-test", help="Run self-contained fail-closed BypassGuard verification")

    p_rep = sub.add_parser("report", help="Generate ROUTING_REPORT.md from real benchmark JSON")
    p_rep.add_argument("--proof", default="proofs/live_routing_benchmark.json")
    p_rep.add_argument("--out", default="ROUTING_REPORT.md")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(message)s",
    )

    config = MixCloakConfig(
        transport_mode=args.mode,
        bridge_url=args.bridge_url,
        socks5h_url=args.socks5h_url,
    )

    if args.command == "audit":
        log_startup_config(config)
        proof_path = Path("proofs/live_routing_benchmark.json")
        out = {"config": config.to_audit_dict()}
        if proof_path.exists():
            proof = load_benchmark_proof(proof_path)
            out["live_proof_summary"] = {
                "execution_mode": proof["execution_mode"],
                "generated_at_utc": proof["generated_at_utc"],
                "mixnet_exit_ip": proof["source_ip_proof"]["mixnet_exit_ip"],
                "ips_differ": proof["source_ip_proof"]["ips_differ"],
                "app_phase_status": proof["bypass_check"]["app_phase_status"],
                "tripwire_status": proof["bypass_check"]["negative_tripwire_test"]["status"],
                "flows_benchmarked": len(proof["latency_benchmarks"]),
            }
        print(json.dumps(out, indent=2))
        return 0

    if args.command == "report":
        out_path = generate_routing_report(Path(args.proof), Path(args.out))
        print(f"[MixCloak] Generated routing report at {out_path}")
        return 0

    if args.command == "sign-tx":
        net = NETWORKS[args.network]
        signer = EIP155Signer(args.private_key)
        signed = signer.sign_transaction(
            nonce=args.nonce,
            gas_price=args.gas_price,
            gas_limit=args.gas_limit,
            to=args.to,
            value_wei=args.value_wei,
            data=args.data,
            chain_id=net.chain_id,
        )
        print(json.dumps(signed.__dict__, indent=2))
        return 0

    if args.command == "bypass-test":
        results = {}
        # 1. Verify plain socks5:// is rejected as DNS leak
        try:
            validate_proxy_url("socks5://127.0.0.1:1080", "socks5h")
            results["dns_leak_socks5_reject"] = "FAIL"
        except DnsLeakError as exc:
            results["dns_leak_socks5_reject"] = f"PASS ({exc})"

        # 2. Verify SocketLeakGuard traps direct socket.getaddrinfo to BSC RPC
        policy = RoutePolicy(
            routed_hosts=set(config.routed_hosts),
            clearnet_exceptions=set(config.clearnet_exceptions),
            fail_closed=True,
        )
        import socket as _socket

        with SocketLeakGuard(policy) as guard:
            try:
                _socket.getaddrinfo("bsc-dataseed.bnbchain.org", 443)
                results["socket_dns_tripwire"] = "FAIL"
            except DnsLeakError:
                results["socket_dns_tripwire"] = f"PASS (blocked {len(guard.events)} leak attempt)"

        # 3. Verify IP canary blocks matching clearnet IP
        bg = BypassGuard(policy=policy, clearnet_baseline_ip="203.0.113.7")
        try:
            bg.verify_canary_ip("203.0.113.7", "https://api.ipify.org")
            results["canary_ip_match_tripwire"] = "FAIL"
        except MixnetBypassError:
            results["canary_ip_match_tripwire"] = "PASS (blocked matching clearnet exit IP)"

        print(json.dumps(results, indent=2))
        ok = all(str(v).startswith("PASS") for v in results.values())
        return 0 if ok else 1

    # Live network commands (`query`, `bep20`)
    transport = StrictMixnetTransport(config=config)
    try:
        agent = BNBPrivacyAgent(transport=transport, network=args.network)
        if args.command == "query":
            res = {
                "network": agent.network.name,
                "chain_id": agent.get_chain_id(),
                "block_number": agent.get_block_number(),
                "gas_price_wei": agent.get_gas_price(),
                "verified_exit_ip": transport.bypass_guard.verified_exit_ip,
            }
            if args.address:
                res["account"] = agent.get_balance(args.address)
                res["nonce"] = agent.get_nonce(args.address)
            print(json.dumps(res, indent=2))
            return 0
        if args.command == "bep20":
            res = agent.read_bep20(args.token, holder=args.holder)
            print(json.dumps(res, indent=2))
            return 0
    finally:
        transport.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
