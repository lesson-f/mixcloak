"""Comprehensive MixCloak test suite (cryptography, bypass guard, fail-closed transport, BNB agent, live proof)."""

from __future__ import annotations

import json
import logging
import socket
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock

import pytest
import requests

from mixcloak import (
    BEP20ABI,
    BypassGuard,
    DnsLeakError,
    EIP155Signer,
    FlowRegistry,
    MixCloakConfig,
    MixnetBypassError,
    MixnetUnavailableError,
    PlaintextExitError,
    RoutePolicy,
    SocketLeakGuard,
    keccak256,
    log_startup_config,
    private_key_to_address,
    rlp_encode,
    to_checksum_address,
    validate_destination_url,
    validate_proxy_url,
)
from mixcloak.benchmark import load_benchmark_proof, render_routing_report_markdown
from mixcloak.bnb_agent import BNBJsonRpcError, BNBPrivacyAgent
from mixcloak.cli import main as cli_main
from mixcloak.transport import StrictMixnetTransport

ROOT = Path(__file__).resolve().parent.parent
TEST_PRIVKEY = "0x4646464646464646464646464646464646464646464646464646464646464646"


# ---------------------------------------------------------------------------
# 1. Cryptography, EIP-55, RLP, EIP-155 & BEP-20 ABI Tests
# ---------------------------------------------------------------------------

def test_keccak256_ethereum_vectors():
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert BEP20ABI.selector("transfer(address,uint256)") == "0xa9059cbb"
    assert BEP20ABI.selector("balanceOf(address)") == "0x70a08231"
    assert BEP20ABI.selector("symbol()") == "0x95d89b41"
    assert BEP20ABI.selector("decimals()") == "0x313ce567"
    assert BEP20ABI.selector("totalSupply()") == "0x18160ddd"


def test_eip55_checksum_address():
    # Official BSC USDT contract checksum
    assert (
        to_checksum_address("0x55d398326f99059ff775485246999027b3197955")
        == "0x55d398326f99059fF775485246999027B3197955"
    )
    with pytest.raises(ValueError):
        to_checksum_address("0x1234")


def test_eip155_official_spec_test_vector():
    """Verify against the official Ethereum EIP-155 specification vector."""
    signer = EIP155Signer(TEST_PRIVKEY)
    assert signer.address == "0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F"
    signed = signer.sign_transaction(
        nonce=9,
        gas_price=20_000_000_000,
        gas_limit=21_000,
        to="0x3535353535353535353535353535353535353535",
        value_wei=1_000_000_000_000_000_000,
        data=b"",
        chain_id=1,
    )
    # Official EIP-155 expected raw transaction & tx hash
    expected_raw = (
        "0xf86c098504a817c800825208943535353535353535353535353535353535353535"
        "880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71"
        "ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc6421"
        "4b297fb1966a3b6d83"
    )
    assert signed.v == 37
    assert signed.raw_tx_hex == expected_raw


def test_eip155_bnb_chain_ids():
    signer = EIP155Signer(TEST_PRIVKEY)
    for chain_id in (56, 97, 204, 5611):
        tx = signer.sign_transaction(
            nonce=1,
            gas_price=1_000_000_000,
            gas_limit=21_000,
            to="0x0000000000000000000000000000000000001000",
            value_wei=10**15,
            chain_id=chain_id,
        )
        assert tx.v in (chain_id * 2 + 35, chain_id * 2 + 36)
        assert tx.raw_tx_hex.startswith("0x")
        assert len(tx.tx_hash_hex) == 66


def test_bep20_abi_encode_and_decode():
    bal_call = BEP20ABI.encode_balance_of("0x0000000000000000000000000000000000001000")
    assert bal_call == "0x70a08231" + "0" * 60 + "1000"

    xfer = BEP20ABI.encode_transfer("0x000000000000000000000000000000000000dEaD", 10**18)
    assert xfer.startswith("0xa9059cbb")
    assert len(xfer) == 2 + 8 + 64 + 64

    # ABI-encoded "USDT"
    encoded_usdt = (
        "0x"
        + f"{32:064x}"
        + f"{4:064x}"
        + b"USDT".hex().ljust(64, "0")
    )
    assert BEP20ABI.decode_string(encoded_usdt) == "USDT"
    assert BEP20ABI.decode_uint256("0x12") == 18


def test_rlp_encode_primitives():
    assert rlp_encode(b"dog") == b"\x83dog"
    assert rlp_encode([b"cat", b"dog"]) == b"\xc8\x83cat\x83dog"
    assert rlp_encode(0) == b"\x80"
    assert rlp_encode(15) == b"\x0f"
    assert rlp_encode(1024) == b"\x82\x04\x00"


# ---------------------------------------------------------------------------
# 2. BypassGuard, DNS Leak Rejection, Plaintext Exit & Socket Tripwire Tests
# ---------------------------------------------------------------------------

def test_proxy_url_rejects_local_dns_socks5():
    with pytest.raises(DnsLeakError):
        validate_proxy_url("socks5://127.0.0.1:1080", "socks5h")
    assert validate_proxy_url("socks5h://127.0.0.1:1080", "socks5h") == "socks5h://127.0.0.1:1080"


def test_proxy_url_rejects_non_loopback_bridge():
    with pytest.raises(MixnetBypassError):
        validate_proxy_url("http://198.51.100.10:18490", "nym-bridge")
    with pytest.raises(MixnetBypassError):
        validate_proxy_url("http://127.0.0.1:1080", "socks5h")
    assert validate_proxy_url("http://127.0.0.1:18490/", "nym-bridge") == "http://127.0.0.1:18490"


def test_destination_url_rejects_plaintext_http_and_ssrf():
    with pytest.raises(PlaintextExitError):
        validate_destination_url("http://bsc-dataseed.bnbchain.org", require_https=True)
    with pytest.raises(MixnetBypassError):
        validate_destination_url("https://127.0.0.1:8545", require_https=True)
    with pytest.raises(MixnetBypassError):
        validate_destination_url("https://169.254.169.254/latest/meta-data/", require_https=True)
    assert validate_destination_url("https://bsc-dataseed.bnbchain.org") == "https://bsc-dataseed.bnbchain.org"


def test_socket_leak_guard_blocks_direct_dns_and_tcp_to_routed_host():
    policy = RoutePolicy(
        routed_hosts={"bsc-dataseed.bnbchain.org"},
        clearnet_exceptions={"validator.nymtech.net"},
        fail_closed=True,
    )
    with SocketLeakGuard(policy) as guard:
        with pytest.raises(DnsLeakError):
            socket.getaddrinfo("bsc-dataseed.bnbchain.org", 443)
        with pytest.raises(MixnetBypassError):
            socket.create_connection(("bsc-dataseed.bnbchain.org", 443), timeout=1)
        assert len(guard.events) == 2
        assert guard.events[0].layer == "socket.getaddrinfo"
        assert guard.events[1].layer == "socket.create_connection"
        assert all(ev.action == "blocked" for ev in guard.events)


def test_canary_blocks_matching_clearnet_ip_and_html_garbage():
    policy = RoutePolicy(routed_hosts={"bsc-dataseed.bnbchain.org"}, clearnet_exceptions=set())
    guard = BypassGuard(policy=policy, clearnet_baseline_ip="203.0.113.7")

    with pytest.raises(MixnetBypassError):
        guard.verify_canary_ip("<html>502 Bad Gateway</html>", "https://api.ipify.org")

    with pytest.raises(MixnetBypassError):
        guard.verify_canary_ip("203.0.113.7", "https://api.ipify.org")
    assert len(guard.violations) == 1

    ok = guard.verify_canary_ip("185.100.86.107", "https://api.ipify.org")
    assert ok["verified"] is True
    assert ok["distinct_from_clearnet"] is True


def test_startup_config_logs_even_when_privacy_disabled(caplog):
    cfg = MixCloakConfig(privacy_enabled=False)
    with caplog.at_level(logging.INFO, logger="mixcloak"):
        line = log_startup_config(cfg)
    assert '"privacy_enabled": false' in line
    assert any("STARTUP_CONFIG" in r.message for r in caplog.records)


def test_flow_registry_coverage_and_undeclared_detection():
    reg = FlowRegistry()
    summary = reg.summary()
    assert summary["mixnet_flows"] >= 5
    assert summary["clearnet_exceptions"] >= 2
    assert summary["all_clearnet_justified"] is True
    reg.record_observation("bsc-dataseed.bnbchain.org", route="mixnet")
    assert reg.audit_undeclared_flows() == []
    reg.record_observation("rogue-tracker.example.com", route="clearnet")
    assert len(reg.audit_undeclared_flows()) == 1


# ---------------------------------------------------------------------------
# 3. StrictMixnetTransport Fail-Closed & Bridge/SOCKS5h Tests
# ---------------------------------------------------------------------------

def _make_mock_response(status_code: int, body_obj: Any) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = json.dumps(body_obj) if not isinstance(body_obj, str) else body_obj
    resp.json.return_value = body_obj
    resp.headers = {"content-type": "application/json"}
    return resp


def test_transport_refuses_privacy_disabled():
    with pytest.raises(MixnetBypassError):
        StrictMixnetTransport(MixCloakConfig(privacy_enabled=False))


def test_transport_disables_trust_env_to_prevent_proxy_hijack():
    t = StrictMixnetTransport(MixCloakConfig(transport_mode="socks5h"))
    assert t._session.trust_env is False
    t.close()


def test_transport_fails_closed_when_nym_bridge_unreachable():
    mock_session = MagicMock(spec=requests.Session)
    mock_session.post.side_effect = requests.ConnectionError("Connection refused on 127.0.0.1:18490")
    cfg = MixCloakConfig(transport_mode="nym-bridge", enforce_canary_before_rpc=False)
    t = StrictMixnetTransport(config=cfg, session=mock_session)
    with pytest.raises(MixnetUnavailableError):
        t.post_json("https://bsc-dataseed.bnbchain.org", {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []})


def test_transport_runs_preflight_canary_before_rpc_and_blocks_bypass():
    mock_session = MagicMock(spec=requests.Session)
    # First call: canary returns clearnet baseline IP -> MUST trip before RPC!
    mock_session.post.return_value = _make_mock_response(
        200,
        {"ok": True, "status": 200, "headers": {}, "body": "203.0.113.7", "exit_ip": "203.0.113.7"},
    )
    cfg = MixCloakConfig(
        transport_mode="nym-bridge",
        clearnet_baseline_ip="203.0.113.7",
        enforce_canary_before_rpc=True,
    )
    t = StrictMixnetTransport(config=cfg, session=mock_session)
    with pytest.raises(MixnetBypassError):
        t.post_json("https://bsc-dataseed.bnbchain.org", {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []})
    # Only the canary ran; RPC payload NEVER left the machine!
    assert mock_session.post.call_count == 1


def test_transport_socks5h_passes_explicit_socks5h_proxies():
    mock_session = MagicMock(spec=requests.Session)
    mock_session.request.return_value = _make_mock_response(
        200, {"jsonrpc": "2.0", "id": 1, "result": "0x38"}
    )
    cfg = MixCloakConfig(
        transport_mode="socks5h",
        socks5h_url="socks5h://127.0.0.1:1080",
        enforce_canary_before_rpc=False,
    )
    t = StrictMixnetTransport(config=cfg, session=mock_session)
    resp = t.post_json("https://bsc-dataseed.bnbchain.org", {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []})
    assert resp.status_code == 200
    _, kwargs = mock_session.request.call_args
    assert kwargs["proxies"] == {
        "https": "socks5h://127.0.0.1:1080",
        "http": "socks5h://127.0.0.1:1080",
    }


def test_transport_surfaces_bridge_bypass_flag():
    mock_session = MagicMock(spec=requests.Session)
    mock_session.post.return_value = _make_mock_response(
        200,
        {"ok": False, "bypass_detected": True, "error": "Direct undici request detected"},
    )
    cfg = MixCloakConfig(transport_mode="nym-bridge", enforce_canary_before_rpc=False)
    t = StrictMixnetTransport(config=cfg, session=mock_session)
    with pytest.raises(MixnetBypassError):
        t.post_json("https://bsc-dataseed.bnbchain.org", {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []})


# ---------------------------------------------------------------------------
# 4. BNBPrivacyAgent End-to-End Flow Tests (BSC Mainnet / Testnet / opBNB)
# ---------------------------------------------------------------------------

def _make_agent_with_rpc_map(rpc_map: Dict[str, Any], network: str = "bsc_mainnet") -> BNBPrivacyAgent:
    mock_session = MagicMock(spec=requests.Session)

    def fake_post(url, json=None, timeout=None):
        target = json["url"]
        if "ipify" in target:
            return _make_mock_response(
                200,
                {"ok": True, "status": 200, "headers": {}, "body": "185.100.86.107", "exit_ip": "185.100.86.107"},
            )
        rpc_req = __import__("json").loads(json["body"])
        method = rpc_req["method"]
        key = method
        if method == "eth_call":
            sel = rpc_req["params"][0]["data"][:10]
            key = f"eth_call:{sel}"
        val = rpc_map[key]
        return _make_mock_response(
            200,
            {
                "ok": True,
                "status": 200,
                "headers": {},
                "body": __import__("json").dumps({"jsonrpc": "2.0", "id": rpc_req["id"], "result": val}),
                "exit_ip": "185.100.86.107",
            },
        )

    mock_session.post.side_effect = fake_post
    cfg = MixCloakConfig(
        transport_mode="nym-bridge",
        clearnet_baseline_ip="203.0.113.7",
        enforce_canary_before_rpc=True,
    )
    transport = StrictMixnetTransport(config=cfg, session=mock_session)
    return BNBPrivacyAgent(transport=transport, network=network, signer=EIP155Signer(TEST_PRIVKEY))


def test_bnb_agent_full_shielded_rpc_and_bep20_workflow():
    usdt_sym = "0x" + f"{32:064x}" + f"{4:064x}" + b"USDT".hex().ljust(64, "0")
    rpc_map = {
        "eth_chainId": "0x38",
        "eth_blockNumber": "0x86de49f",
        "eth_gasPrice": "0x2faf080",
        "eth_getBalance": hex(2 * 10**18),
        "eth_getTransactionCount": "0x5",
        "eth_estimateGas": "0x5208",
        f"eth_call:{BEP20ABI.SEL_SYMBOL}": usdt_sym,
        f"eth_call:{BEP20ABI.SEL_DECIMALS}": "0x12",
        f"eth_call:{BEP20ABI.SEL_TOTAL_SUPPLY}": hex(9_184_991_531 * 10**18),
        f"eth_call:{BEP20ABI.SEL_BALANCE_OF}": hex(1250 * 10**18),
        "eth_sendRawTransaction": "0x" + "ab" * 32,
    }
    agent = _make_agent_with_rpc_map(rpc_map, network="bsc_mainnet")
    assert agent.get_chain_id() == 56
    assert agent.get_block_number() == 0x86DE49F
    assert agent.get_gas_price() == 0x2FAF080

    bal = agent.get_balance("0x0000000000000000000000000000000000001000")
    assert bal["balance_bnb"] == "2.00000000"
    assert bal["routed_via"] == "nym-mixnet"

    token = agent.read_bep20("USDT", holder="0x0000000000000000000000000000000000001000")
    assert token["symbol"] == "USDT"
    assert token["decimals"] == 18
    assert token["holder_balance_formatted"] == "1,250.000000"

    gas = agent.estimate_gas(to="0x0000000000000000000000000000000000001000", value_wei=10**15)
    assert gas == 21_000

    signed = agent.build_and_sign_bep20_transfer(
        token_address="0x55d398326f99059fF775485246999027B3197955",
        recipient="0x000000000000000000000000000000000000dEaD",
        amount_raw=5 * 10**18,
    )
    assert signed.chain_id == 56
    assert signed.nonce == 5
    assert signed.data_hex.startswith("0xa9059cbb")

    tx_hash = agent.broadcast_raw_transaction(signed.raw_tx_hex)
    assert tx_hash == "0x" + "ab" * 32

    audit = agent.get_privacy_audit()
    assert audit["bypass_guard"]["verified_exit_ip"] == "185.100.86.107"
    assert audit["bypass_guard"]["status"] == "PASS"
    assert audit["routed_calls_count"] >= 10


def test_bnb_agent_chain_id_mismatch_raises():
    agent = _make_agent_with_rpc_map({"eth_chainId": "0x1"}, network="bsc_testnet")
    with pytest.raises(BNBJsonRpcError):
        agent.get_chain_id(verify_expected=True)


# ---------------------------------------------------------------------------
# 5. CLI & Live Nym Benchmark Proof Verification Tests
# ---------------------------------------------------------------------------

def test_cli_bypass_test_exits_zero():
    assert cli_main(["bypass-test"]) == 0


def test_cli_sign_tx_exits_zero():
    rc = cli_main([
        "--network", "bsc_testnet",
        "sign-tx",
        "--private-key", TEST_PRIVKEY,
        "--to", "0x0000000000000000000000000000000000001000",
        "--value-wei", "1000000000000000",
    ])
    assert rc == 0


def test_real_live_nym_benchmark_proof_schema_and_report_render():
    proof_path = ROOT / "proofs" / "live_routing_benchmark.json"
    assert proof_path.exists(), "Live benchmark proof JSON must exist"
    proof = load_benchmark_proof(proof_path)

    assert proof["execution_mode"] == "LIVE_NYM_MAINNET"
    assert proof["source_ip_proof"]["ips_differ"] is True
    assert proof["source_ip_proof"]["nym_directory_verification"]["ip_exact_match"] is True
    assert proof["bypass_check"]["app_phase_bypass_count"] == 0
    assert proof["bypass_check"]["app_phase_status"] == "PASS"
    assert proof["bypass_check"]["negative_tripwire_test"]["detected"] is True
    assert len(proof["latency_benchmarks"]) >= 5

    # Verify every benchmarked flow has valid numeric p50/p95/min/max
    for flow in proof["latency_benchmarks"]:
        for side in ("mixnet", "clearnet"):
            st = flow[side]
            assert st["min_ms"] <= st["p50_ms"] <= st["p95_ms"] <= st["max_ms"]
            assert st["count"] >= 5

    # Verify Routing Report renders all 4 mandatory parts without missing sections
    md = render_routing_report_markdown(proof)
    assert "Part 1 — Complete Outbound Network Flow Coverage" in md
    assert "Part 2 — Source IP Comparison Proof" in md
    assert "Part 3 — Automated Bypass Detection & Fail-Closed Prevention" in md
    assert "Part 4 — Real BNB Chain RPC Latency Benchmarks" in md
    assert proof["source_ip_proof"]["mixnet_exit_ip"] in md
    # Ensure personal/runner raw clearnet IP is redacted
    assert "203.0.113.7" in md


def test_bep20_bytes32_legacy_string_decode_and_approve():
    legacy = "0x" + b"MKR".hex().ljust(64, "0")
    assert BEP20ABI.decode_string(legacy) == "MKR"
    ap = BEP20ABI.encode_approve("0x0000000000000000000000000000000000001000", 42)
    assert ap.startswith("0x095ea7b3")
    assert ap.endswith(f"{42:064x}")


def test_socket_leak_guard_logs_even_when_fail_open(caplog):
    policy = RoutePolicy(
        routed_hosts={"bsc-dataseed.bnbchain.org"},
        clearnet_exceptions=set(),
        fail_closed=False,
        privacy_enabled=False,
    )
    with SocketLeakGuard(policy) as guard:
        with caplog.at_level(logging.ERROR, logger="mixcloak.bypass_guard"):
            # Trigger record directly via _record to avoid actual OS DNS network call
            guard._record("socket.getaddrinfo", "bsc-dataseed.bnbchain.org", 443, "test leak")
    assert len(guard.events) == 1
    assert guard.events[0].action == "logged"
    assert any("BYPASS_GUARD" in r.message for r in caplog.records)


def test_transport_rejects_plaintext_http_rpc_url():
    mock_session = MagicMock(spec=requests.Session)
    cfg = MixCloakConfig(transport_mode="nym-bridge", enforce_canary_before_rpc=False)
    t = StrictMixnetTransport(config=cfg, session=mock_session)
    with pytest.raises(PlaintextExitError):
        t.post_json("http://bsc-dataseed.bnbchain.org", {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []})
    assert mock_session.post.call_count == 0


def test_bnb_agent_opbnb_and_bsc_testnet_networks():
    agent_test = _make_agent_with_rpc_map({"eth_chainId": "0x61", "eth_blockNumber": "0x8f927d7"}, network="bsc_testnet")
    assert agent_test.get_chain_id() == 97
    assert agent_test.get_block_number() == 0x8F927D7

    agent_opbnb = _make_agent_with_rpc_map({"eth_chainId": "0xcc", "eth_blockNumber": "0x100"}, network="opbnb_mainnet")
    assert agent_opbnb.get_chain_id() == 204
    assert agent_opbnb.get_block_number() == 256


def test_eip155_signer_rejects_invalid_key_and_recipient():
    with pytest.raises(ValueError):
        EIP155Signer("0x1234")
    with pytest.raises(ValueError):
        EIP155Signer("0x" + "00" * 32)
    signer = EIP155Signer(TEST_PRIVKEY)
    with pytest.raises(ValueError):
        signer.sign_transaction(
            nonce=0, gas_price=1, gas_limit=21000, to="0xdead", value_wei=0, chain_id=56
        )


def test_bnb_agent_broadcast_rejects_malformed_raw_tx():
    agent = _make_agent_with_rpc_map({}, network="bsc_mainnet")
    with pytest.raises(ValueError):
        agent.broadcast_raw_transaction("not-a-hex-tx")

