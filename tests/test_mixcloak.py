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
    with StrictMixnetTransport(config=cfg, session=mock_session) as t:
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
    with StrictMixnetTransport(config=cfg, session=mock_session) as t:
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
    with StrictMixnetTransport(config=cfg, session=mock_session) as t:
        resp = t.post_json("https://bsc-dataseed.bnbchain.org", {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []})
    assert resp.status_code == 200
    _, kwargs = mock_session.request.call_args
    assert kwargs["proxies"] == {
        "https": "socks5h://127.0.0.1:1080",
    }
    assert kwargs["allow_redirects"] is False


def test_transport_surfaces_bridge_bypass_flag():
    mock_session = MagicMock(spec=requests.Session)
    mock_session.post.return_value = _make_mock_response(
        200,
        {"ok": False, "bypass_detected": True, "error": "Direct undici request detected"},
    )
    cfg = MixCloakConfig(transport_mode="nym-bridge", enforce_canary_before_rpc=False)
    with StrictMixnetTransport(config=cfg, session=mock_session) as t:
        with pytest.raises(MixnetBypassError):
            t.post_json("https://bsc-dataseed.bnbchain.org", {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []})


# ---------------------------------------------------------------------------
# 4. BNBPrivacyAgent End-to-End Flow Tests (BSC Mainnet / Testnet / opBNB)
# ---------------------------------------------------------------------------

def _make_agent_with_rpc_map(rpc_map: Dict[str, Any], network: str = "bsc_mainnet") -> BNBPrivacyAgent:
    mock_session = MagicMock(spec=requests.Session)

    def fake_post(url, json=None, timeout=None, **kwargs):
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
        install_socket_guard=False,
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
    with StrictMixnetTransport(config=cfg, session=mock_session) as t:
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


# ---------------------------------------------------------------------------
# 6. Adversarial Security, Cryptography & Hygiene Regression Tests
# ---------------------------------------------------------------------------

def test_proxy_url_rejects_non_loopback_socks5h_and_embedded_credentials():
    with pytest.raises(MixnetBypassError):
        validate_proxy_url("socks5h://198.51.100.10:1080", "socks5h")
    with pytest.raises(MixnetBypassError):
        validate_proxy_url("socks5h://remote-proxy.example.com:1080", "socks5h")
    with pytest.raises(MixnetBypassError):
        validate_proxy_url("socks5h://user:secret@127.0.0.1:1080", "socks5h")
    with pytest.raises(MixnetBypassError):
        validate_proxy_url("http://user:secret@127.0.0.1:18490", "nym-bridge")


def test_destination_url_blocks_parser_differential_numeric_hex_octal_cgnat_and_localhost_tld():
    blocked_targets = [
        "https://localhost./rpc",
        "https://sub.localhost/rpc",
        "https://internal-node.local/rpc",
        "https://metadata.internal/rpc",
        "https://2130706433",          # 127.0.0.1 as 32-bit decimal
        "https://0x7f000001",          # 127.0.0.1 as hex
        "https://0177.0.0.1",          # 127.0.0.1 as octal
        "https://100.64.0.1",          # RFC 6598 CGNAT
        "https://224.0.0.1",           # Multicast
        "https://0.0.0.0",             # Unspecified
        "https://[::ffff:127.0.0.1]",  # IPv4-mapped IPv6 loopback
        "https://[::ffff:169.254.169.254]",  # IPv4-mapped IPv6 link-local metadata
        "https://user:pass@bsc-dataseed.bnbchain.org",
    ]
    for bad in blocked_targets:
        with pytest.raises(MixnetBypassError, match="Blocked"):
            validate_destination_url(bad, require_https=True)


def test_transport_blocks_https_to_http_and_private_redirect_downgrade():
    # 1. socks5h mode: upstream 302 redirect to http:// MUST raise PlaintextExitError
    mock_socks_session = MagicMock(spec=requests.Session)
    redir_http = _make_mock_response(302, "")
    redir_http.headers = {"Location": "http://bsc-dataseed.bnbchain.org/downgraded"}
    mock_socks_session.request.return_value = redir_http
    cfg_socks = MixCloakConfig(transport_mode="socks5h", enforce_canary_before_rpc=False)
    with StrictMixnetTransport(config=cfg_socks, session=mock_socks_session) as t:
        with pytest.raises(PlaintextExitError):
            t.post_json("https://bsc-dataseed.bnbchain.org", {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []})

    # 2. nym-bridge mode: upstream 307 redirect to private metadata IP MUST raise MixnetBypassError
    mock_bridge_session = MagicMock(spec=requests.Session)
    mock_bridge_session.post.return_value = _make_mock_response(
        200,
        {
            "ok": True,
            "status": 307,
            "headers": {"location": "https://169.254.169.254/latest/meta-data/"},
            "body": "",
            "exit_ip": "185.100.86.107",
        },
    )
    cfg_bridge = MixCloakConfig(transport_mode="nym-bridge", enforce_canary_before_rpc=False)
    with StrictMixnetTransport(config=cfg_bridge, session=mock_bridge_session) as t:
        with pytest.raises(MixnetBypassError):
            t.post_json("https://bsc-dataseed.bnbchain.org", {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []})


def test_transport_auto_installs_socket_leak_guard_and_uninstalls_on_close():
    mock_session = MagicMock(spec=requests.Session)
    cfg = MixCloakConfig(transport_mode="nym-bridge", enforce_canary_before_rpc=False, install_socket_guard=True)
    with StrictMixnetTransport(config=cfg, session=mock_session) as t:
        assert t.bypass_guard.socket_guard._installed is True
        with pytest.raises(DnsLeakError):
            socket.getaddrinfo("bsc-dataseed.bnbchain.org", 443)
    assert t.bypass_guard.socket_guard._installed is False


def test_socket_leak_guard_traps_gethostbyname_gethostbyname_ex_and_bnbchain_subdomains():
    policy = RoutePolicy(
        routed_hosts={"bsc-dataseed.bnbchain.org"},
        clearnet_exceptions={"validator.nymtech.net"},
        fail_closed=True,
    )
    with SocketLeakGuard(policy) as guard:
        with pytest.raises(DnsLeakError):
            socket.gethostbyname("bsc-dataseed.bnbchain.org")
        with pytest.raises(DnsLeakError):
            socket.gethostbyname_ex("bsc-dataseed1.bnbchain.org.")
        assert len(guard.events) == 2
        assert guard.events[0].layer == "socket.gethostbyname"
        assert guard.events[1].layer == "socket.gethostbyname_ex"


def test_flow_registry_flags_mixnet_host_on_clearnet_route_and_allows_fallback_hosts():
    policy = RoutePolicy(routed_hosts={"bsc-dataseed.bnbchain.org"}, clearnet_exceptions=set())
    bg = BypassGuard(policy=policy)
    # Fallback echo & RPC hosts routed via mixnet are declared and valid
    bg.flow_registry.record_observation("icanhazip.com", route="mixnet", method="GET")
    bg.flow_registry.record_observation("bsc-dataseed.defibit.io", route="mixnet", method="POST")
    assert bg.flow_registry.audit_undeclared_flows() == []
    assert bg.audit_report()["status"] == "PASS"

    # A mixnet-only host observed on clearnet MUST be flagged as a route violation!
    bg.flow_registry.record_observation("bsc-dataseed.bnbchain.org", route="clearnet", method="POST")
    violations = bg.flow_registry.audit_undeclared_flows()
    assert len(violations) == 1
    assert violations[0]["host"] == "bsc-dataseed.bnbchain.org"
    assert bg.audit_report()["status"] == "VIOLATIONS_DETECTED"


def test_transport_forwards_bridge_bearer_token_and_raises_on_401_403():
    mock_session = MagicMock(spec=requests.Session)
    mock_session.post.return_value = _make_mock_response(
        200,
        {"ok": True, "status": 200, "headers": {}, "body": '{"jsonrpc":"2.0","id":1,"result":"0x38"}'},
    )
    cfg = MixCloakConfig(
        transport_mode="nym-bridge",
        bridge_auth_token="test-bridge-token-99",
        enforce_canary_before_rpc=False,
    )
    with StrictMixnetTransport(config=cfg, session=mock_session) as t:
        t.post_json("https://bsc-dataseed.bnbchain.org", {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []})
        _, kwargs = mock_session.post.call_args
        assert kwargs["headers"]["Authorization"] == "Bearer test-bridge-token-99"

        mock_session.post.return_value = _make_mock_response(403, {"ok": False, "error": "Forbidden"})
        with pytest.raises(MixnetBypassError):
            t.post_json("https://bsc-dataseed.bnbchain.org", {"jsonrpc": "2.0", "id": 2, "method": "eth_chainId", "params": []})


def test_keccak256_differs_from_nist_sha3_and_handles_rate_boundaries():
    import hashlib

    # Ethereum Keccak-256 uses 0x01 domain padding, NOT NIST FIPS-202 SHA3-256 (0x06)
    assert keccak256(b"") != hashlib.sha3_256(b"").digest()
    assert keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    # Rate boundary tests (rate = 136 bytes: 135 = single-byte 0x81 pad; 136 = full extra block)
    assert len(keccak256(b"a" * 135)) == 32
    assert len(keccak256(b"a" * 136)) == 32
    assert keccak256(b"a" * 135) != keccak256(b"a" * 136)


def test_eip155_low_s_invariants_and_strict_bounds_validation():
    from mixcloak.crypto_eip155 import _SECP_N

    # Uppercase 0X prefix accepted cleanly
    signer = EIP155Signer("0X" + TEST_PRIVKEY[2:].upper())
    for nonce in range(10):
        tx = signer.sign_transaction(
            nonce=nonce,
            gas_price=3_000_000_000,
            gas_limit=21_000,
            to="0X55D398326F99059FF775485246999027B3197955",
            value_wei=nonce * 10**12,
            chain_id=56,
        )
        assert 1 <= tx.s <= _SECP_N // 2
        assert tx.v in (56 * 2 + 35, 56 * 2 + 36)

    with pytest.raises(ValueError):
        signer.sign_transaction(nonce=0, gas_price=1, gas_limit=21000, to="", value_wei=0, chain_id=0)
    with pytest.raises(ValueError):
        signer.sign_transaction(nonce=0, gas_price=1, gas_limit=0, to="", value_wei=0, chain_id=56)
    with pytest.raises(ValueError):
        signer.sign_transaction(nonce=-1, gas_price=1, gas_limit=21000, to="", value_wei=0, chain_id=56)


def test_bep20_abi_rejects_truncated_out_of_bounds_and_odd_hex_payloads():
    with pytest.raises(ValueError):
        BEP20ABI.decode_string("0x123")  # odd length
    # Offset points past buffer end (0x1000 bytes)
    bad_offset = "0x" + f"{4096:064x}" + f"{4:064x}" + b"USDT".hex().ljust(64, "0")
    with pytest.raises(ValueError, match="offset out of bounds"):
        BEP20ABI.decode_string(bad_offset)
    # Length claims 200 bytes when only 32 bytes follow
    truncated = "0x" + f"{32:064x}" + f"{200:064x}" + b"USDT".hex().ljust(64, "0")
    with pytest.raises(ValueError, match="truncated"):
        BEP20ABI.decode_string(truncated)


def test_node_bridge_csrf_dns_rebinding_auth_and_ssrf_guards():
    import shutil
    import subprocess

    if not shutil.which("node"):
        pytest.skip("Node.js not available")

    script = """
    import assert from 'node:assert/strict';
    import { validateBridgeRequestSecurity, validateBridgeTargetUrl } from './mixcloak_bridge.mjs';

    // 1. DNS-rebinding Host header blocked
    assert.equal(validateBridgeRequestSecurity({ host: 'evil-rebind.com:18490' }, 18490, '').status, 403);
    assert.equal(validateBridgeRequestSecurity({ host: '127.0.0.1:18490' }, 18490, '').ok, true);

    // 2. Drive-by browser Origin & Sec-Fetch-Site CSRF blocked
    assert.equal(validateBridgeRequestSecurity({ host: '127.0.0.1:18490', origin: 'https://evil.example' }, 18490, '').status, 403);
    assert.equal(validateBridgeRequestSecurity({ host: '127.0.0.1:18490', 'sec-fetch-site': 'cross-site' }, 18490, '').status, 403);

    // 3. Bearer token auth enforced when configured
    assert.equal(validateBridgeRequestSecurity({ host: '127.0.0.1:18490' }, 18490, 's3cr3t').status, 401);
    assert.equal(validateBridgeRequestSecurity({ host: '127.0.0.1:18490', authorization: 'Bearer wrong' }, 18490, 's3cr3t').status, 401);
    assert.equal(validateBridgeRequestSecurity({ host: '127.0.0.1:18490', authorization: 'Bearer s3cr3t' }, 18490, 's3cr3t').ok, true);

    // 4. Target URL HTTPS, SSRF & allowlist enforcement
    const plain = validateBridgeTargetUrl('http://bsc-dataseed.bnbchain.org');
    assert.equal(plain.ok, false);
    assert.equal(plain.plaintext_blocked, true);
    assert.equal(validateBridgeTargetUrl('https://127.0.0.1:8545').ok, false);
    assert.equal(validateBridgeTargetUrl('https://169.254.169.254/latest/meta-data/').ok, false);
    assert.equal(validateBridgeTargetUrl('https://100.64.0.1/').ok, false);
    assert.equal(validateBridgeTargetUrl('https://untrusted-exfil.example.com/').status, 403);
    assert.equal(validateBridgeTargetUrl('https://bsc-dataseed.bnbchain.org').ok, true);
    assert.equal(validateBridgeTargetUrl('https://api.ipify.org').ok, true);
    """
    res = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        cwd=str(ROOT / "node_client"),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert res.returncode == 0, f"Node bridge security assertions failed: {res.stderr}"


def test_node_ethers_adapter_blocks_ssrf_and_plaintext():
    import shutil
    import subprocess

    if not shutil.which("node"):
        pytest.skip("Node.js not available")

    script = """
    import assert from 'node:assert/strict';
    import { assertSafeHttpsDestination, strictBnbMixFetch, strictEthersGetUrl } from './bnb_ethers_adapter.mjs';

    assert.throws(() => assertSafeHttpsDestination('http://bsc-dataseed.bnbchain.org'), /PlaintextExitError/);
    assert.throws(() => assertSafeHttpsDestination('https://127.0.0.1:8545'), /BypassGuard/);
    assert.throws(() => assertSafeHttpsDestination('https://[::ffff:127.0.0.1]/'), /BypassGuard/);
    assert.throws(() => assertSafeHttpsDestination('https://foo.localhost/'), /BypassGuard/);
    assert.equal(assertSafeHttpsDestination('https://opbnb-mainnet-rpc.bnbchain.org').hostname, 'opbnb-mainnet-rpc.bnbchain.org');

    // Tunnel not initialized -> must fail-closed (never fall back to native clearnet fetch)
    await assert.rejects(() => strictBnbMixFetch('https://bsc-dataseed.bnbchain.org'), /fail-closed/);
    await assert.rejects(() => strictEthersGetUrl({ url: 'https://bsc-dataseed.bnbchain.org' }), /fail-closed/);
    """
    res = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        cwd=str(ROOT / "node_client"),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert res.returncode == 0, f"Node ethers adapter assertions failed: {res.stderr}"


def test_web_console_github_pages_subpath_csp_and_xss_escaping():
    import re

    docs_html = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    web_html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")

    # 1. Relative data fetch path for GitHub Pages subpath (/mixcloak/)
    assert "./data/live_routing_benchmark.json" in docs_html
    assert 'fetch("/data/' not in docs_html and "fetch('/data/" not in docs_html
    assert re.search(r'(?:src|href)=["\']/(?!/)', docs_html) is None

    # 2. Strict CSP omitting routed BNB RPC hosts while permitting Nym WSS + validator directory
    assert 'http-equiv="Content-Security-Policy"' in docs_html
    assert "connect-src 'self' wss: https://validator.nymtech.net;" in docs_html
    assert "bsc-dataseed.bnbchain.org" not in docs_html.split('Content-Security-Policy"')[1].split("/>")[0]

    # 3. DOM XSS escaping & WebSocket/sendBeacon LeakGuard installed
    assert "function escHtml(" in web_html
    assert "escHtml(dir.hostname)" in web_html
    assert "escHtml(bep20.symbol)" in web_html
    assert "window.WebSocket = function" in web_html
    assert "navigator.sendBeacon = function" in web_html

    # 4. Inline JSON block cannot contain raw unescaped '</script'
    inline_json_block = docs_html.split('<script id="mixcloak-proof-data" type="application/json">')[1].split("</script>")[0]
    assert "</script" not in inline_json_block.lower()
    parsed_inline = json.loads(inline_json_block)
    assert parsed_inline["source_ip_proof"]["mixnet_exit_ip"] == "185.100.86.107"


def test_zero_leaked_ips_or_local_paths_in_tracked_files():
    import re

    ip4_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    allowed_ips = {
        "127.0.0.1",        # Loopback
        "0.0.0.0",          # Unspecified test vector
        "100.64.0.1",       # RFC 6598 CGNAT test vector
        "169.254.169.254",  # Link-local metadata SSRF test vector
        "185.100.86.107",   # Live Nym Mainnet IPR Exit Node #2895 (Finland)
        "198.51.100.10",    # RFC 5737 TEST-NET-2 vector
        "203.0.113.7",      # RFC 5737 TEST-NET-3 redacted baseline IP
        "224.0.0.1",        # Multicast SSRF test vector
    }
    forbidden_tokens = ("douyin" + "-speech-factory", "C:\\" + "Users\\", "C:/" + "Users/")

    for p in ROOT.rglob("*"):
        if any(part in {".git", "node_modules", "__pycache__", ".pytest_cache"} for part in p.parts) or p.is_dir():
            continue
        if p.suffix.lower() in {".png", ".mp4", ".pyc"}:
            continue
        txt = p.read_text(encoding="utf-8", errors="ignore")
        found_ips = set(ip4_re.findall(txt))
        unexpected = found_ips - allowed_ips
        assert not unexpected, f"Unexpected IPv4 address(es) {unexpected} found in {p}"
        txt_lower = txt.lower()
        for tok in forbidden_tokens:
            assert tok.lower() not in txt_lower, f"Leaked local machine path ({tok}) found in {p}"


def test_cross_document_routing_report_and_readme_metric_consistency():
    proof = load_benchmark_proof(ROOT / "proofs" / "live_routing_benchmark.json")
    docs_proof = load_benchmark_proof(ROOT / "docs" / "data" / "live_routing_benchmark.json")
    assert proof == docs_proof

    report_md = (ROOT / "ROUTING_REPORT.md").read_text(encoding="utf-8")
    readme_md = (ROOT / "README.md").read_text(encoding="utf-8")
    assert render_routing_report_markdown(proof).strip() == report_md.strip()

    for key_metric in (
        proof["source_ip_proof"]["mixnet_exit_ip"],
        proof["source_ip_proof"]["clearnet_ip_sha256_prefix"],
        str(proof["source_ip_proof"]["nym_directory_verification"]["node_id"]),
        proof["source_ip_proof"]["nym_directory_verification"]["hostname"],
        proof["bep20_live_proof"]["total_supply_formatted"],
    ):
        assert key_metric in report_md
        assert key_metric in readme_md


