# MixCloak — Official Nym Mixnet Routing Report

> **Execution Mode**: `LIVE_NYM_MAINNET` (100% real Nym Mainnet mixnet traffic — zero mocked/fabricated latency or IP data)  
> **Generated (UTC)**: `2026-12-25T13:53:24.333Z`  
> **Author**: `LessonF (lesson-f)`  
> **Runtime**: Node.js `v24.14.1` · `@nymproject/mix-fetch@3.1.2` · `@nymproject/mix-tunnel@0.3.7` (`smolmix-wasm` + 3-hop Sphinx mixing + Poisson delays + cover traffic enabled)  
> **Raw Machine-Verifiable Proof**: [`proofs/live_routing_benchmark.json`](proofs/live_routing_benchmark.json)

---

## Executive Summary

| Verification Pillar | Result | Evidence |
|---|---|---|
| **1. Network-Flow Coverage** | **100% BNB RPCs on Mixnet** | All 4 BNB Chain RPC endpoints (BSC Mainnet 56, BSC Testnet 97, opBNB Mainnet 204, opBNB Testnet 5611), BEP-20 calls, IP canary, and DNS travel through Nym; only 2 mandatory Nym tunnel flows (+ audit-only baseline) touch clearnet. |
| **2. Source-IP Proof** | **PASS (`ips_differ = True`)** | Same echo service (`https://api.ipify.org`) saw **`185.100.86.107`** via Nym mixnet vs. `203.0.113.7 (RFC 5737 redacted)` direct — and `185.100.86.107` is authoritatively verified as Nym Mainnet IPR Node `#2895` (`exit-node.finland-2.nym.cat`). |
| **3. Automated Bypass Guard** | **PASS (0 leaks) + Tripwire Verified** | Node.js `net.client.socket` + `undici:request:create` observed **`0`** direct connections during `app` phase; simulated clearnet leak to `bsc-dataseed.bnbchain.org` tripped immediately (`PASS_TRIPWIRE_CAUGHT_LEAK`); Python `SocketLeakGuard` + Browser CSP enforce fail-closed blocking. |
| **4. Latency Benchmark** | **7 Real BNB Chain Flows Measured** | Tunnel setup `17174.8 ms`; warm steady-state mixnet median (`p50`) measured across **7 real BSC Mainnet, BSC Testnet, and opBNB Mainnet RPC flows** (5 iterations each, clearnet vs. Nym mixnet). |

---

## Part 1 — Complete Outbound Network Flow Coverage

Every outbound network flow of **MixCloak** (Python SDK, Node.js bridge, and static Web Console) is explicitly classified below. Per Nym's *Integrating Guide*, resolved routing configuration is **logged unconditionally at startup even if `privacy_enabled=false`**, so "disabled" and "never ran" never look identical.

| Flow ID | Destination | Protocol | Route | Carries User/Wallet Identity? | Justification / Clearnet Exception Explanation |
|---|---|---|---|---|---|
| `bsc_mainnet_rpc` | `https://bsc-dataseed.bnbchain.org` | HTTPS (JSON-RPC 2.0) | **`mixnet`** | Yes (wallet addresses, balances, signed raw txs) | All BSC Mainnet wallet & agent queries/broadcasts traverse 3-hop Nym Sphinx mixnet + IPR exit; end-to-end TLS inside smolmix-wasm/SOCKS5h. |
| `bsc_testnet_rpc` | `https://bsc-testnet-dataseed.bnbchain.org` | HTTPS (JSON-RPC 2.0) | **`mixnet`** | Yes (testnet addresses, txs, contract reads) | All BSC Testnet (chainId 97) RPC calls are routed through Nym mixnet with fail-closed BypassGuard. |
| `opbnb_mainnet_rpc` | `https://opbnb-mainnet-rpc.bnbchain.org` | HTTPS (JSON-RPC 2.0) | **`mixnet`** | Yes (L2 addresses, balances, tx broadcasts) | All opBNB Mainnet (chainId 204) RPC calls are routed through Nym mixnet. |
| `opbnb_testnet_rpc` | `https://opbnb-testnet-rpc.bnbchain.org` | HTTPS (JSON-RPC 2.0) | **`mixnet`** | Yes (L2 testnet addresses & calls) | All opBNB Testnet (chainId 5611) RPC calls are routed through Nym mixnet. |
| `ip_echo_canary_mixnet` | `https://api.ipify.org (fallbacks: icanhazip.com, checkip.amazonaws.com)` | HTTPS (GET) | **`mixnet`** | No (pre-flight exit IP check only) | Executed before wallet payloads leave the machine to verify active Nym exit IP differs from clearnet IP. |
| `tunneled_dns` | `DoH resolver inside smolmix-wasm / Remote DNS via socks5h://` | DoH over Mixnet / SOCKS5h ATYP=0x03 | **`mixnet`** | Yes (RPC hostnames queried by wallet) | DNS resolution for routed RPC hosts is performed inside the tunnel (never local OS DNS) to prevent ISP/resolver correlation. |
| `nym_topology_bootstrap` | `https://validator.nymtech.net` | HTTPS (REST) | `clearnet` (exception) | No (public network topology only) | Mandatory Nym bootstrap exception: client must fetch mainnet topology and IPR exit directory before constructing Sphinx packets. |
| `nym_entry_gateway_ws` | `wss://<selected-entry-gateway>:9001` | WSS (Sphinx packet transport) | `clearnet` (exception) | No payload/destination visibility | Mandatory Nym transport exception: carries layered Sphinx packets to the entry gateway. Entry sees source IP but cannot see target RPC host or payload. |
| `benchmark_direct_baseline` | `Echo service & BSC/opBNB RPCs (benchmark audit mode ONLY)` | HTTPS | `clearnet` (exception) | No (synthetic non-wallet benchmark calls only; disabled in wallet runtime) | Benchmark-only exception: strictly disabled in normal agent/wallet operation; used exclusively during Routing Report baseline generation. |

### Non-Routable Browser Sources & Hackathon Scope Compliance
- **Zero hidden clearnet leaks in Web Console (`docs/index.html`)**: No external Google Fonts, no third-party CDNs, no analytics beacons, no cross-origin iframes, no third-party WebSocket relays. All UI assets, charts, and SVGs are 100% self-hosted.
- **Explicit Scope Compliance (BNB Privacy Hackathon — Nym Track)**: MixCloak intentionally targets wallet/agent RPC privacy (`eth_chainId`, `eth_blockNumber`, `eth_getBalance`, BEP-20 `eth_call`, `eth_gasPrice`, `eth_estimateGas`, offline EIP-155 signing + shielded `eth_sendRawTransaction`). It does **not** route MEV-sensitive swaps, high-frequency grid trading, bulk file uploads, or B402 merchant-to-facilitator traffic.
- **DNS Resolver Hygiene**: In `nym-bridge` (`smolmix-wasm`), hostnames resolve inside the mixnet tunnel via DoH (`dohEndpoints`); in `socks5h` mode, `validate_proxy_url()` enforces `socks5h://` (SOCKS5 `ATYP=0x03` remote DNS) and raises `DnsLeakError` on plain `socks5://`.

---

## Part 2 — Source IP Comparison Proof (WITH vs. WITHOUT Nym Mixnet)

Both measurements queried the **exact same IP echo service** (`https://api.ipify.org`) in the same benchmark run (`app` phase via `mixFetch`, then `baseline` phase via direct `fetch`). Per Nym's official Routing Report guidelines, the runner's clearnet IP is redacted to an RFC 5737 documentation address while preserving a truncated SHA-256 commitment (`81e6179d364d`) for independent auditability.

| Path | Echo Service | Observed Source IP | Latency | Result |
|---|---|---|---|---|
| **WITHOUT Nym Mixnet (Direct Clearnet)** | `https://api.ipify.org` | `203.0.113.7 (RFC 5737 redacted)` *(sha256:`81e6179d364d`)* | `622.2 ms` | Baseline host IP exposed |
| **WITH Nym Mixnet (`@nymproject/mix-fetch`)** | `https://api.ipify.org` | **`185.100.86.107`** | `15076 ms` | **IP Hidden & Rotated (`ips_differ = True`)** |

### Authoritative Nym Mainnet Exit Verification
- **Entry Gateway (Clearnet WSS)**: `wss://gw-us-02.nym.aethergate.org:9001/` (Gateway ID: `DTmdCCQSa6myTdfRzpJwBjAYtXyzZvPDsEwx8SStQKom`)
- **Auto-Discovered IPR Pool**: `626` live Nym mainnet IPR candidates
- **Selected IPR Address**: `BfvAQbZuKGVFRAZJ3b4eRzwinNHF2KNZ6ubGFUJxp5GB.BuPAMdLUQyagK1B27yXXumahfHzRjF2y7ZpnVP6cz92m@EgkVwrU4gy8CFVgzGFu6gRSRXEmV52h2t4n1J6MKMQnS` (handshake in `1.271s`)
- **Official Nym Directory Cross-Check (`validator.nymtech.net`)**: **VERIFIED MATCH** across `885` active Nym mainnet nodes!
  - **Node ID**: `2895`
  - **Exit Hostname**: `exit-node.finland-2.nym.cat`
  - **Registered IP(s)**: `185.100.86.107` (`ip_exact_match=True`)
  - **Ed25519 Identity Key**: `EgkVwrU4gy8CFVgzGFu6gRSRXEmV52h2t4n1J6MKMQnS`
  - **Location**: `FI`
  - **Declared Role**: `exit_ipr=True`, `exit_nr=True`

---

## Part 3 — Automated Bypass Detection & Fail-Closed Prevention

MixCloak implements **defense-in-depth** across all three runtimes recommended in Nym's official *Prove the Traffic Went Through the Mixnet* specification (**Detection**, **Positive Proof**, and **Enforcement**):

### 3.1 Node.js Runtime Check (`net.client.socket` + `undici:request:create`)
- **Node.js Version**: `v24.14.1` (meets Nym's `>=22.17.0` / `>=24.2.0` requirement so every TCP socket from `fetch`, `WebSocket`, `http`, and `https` is published).
- **Phase Isolation**:
  - `setup` phase sockets (tunnel bootstrap to `validator.nymtech.net` & entry gateway): `6` sockets
  - `app` phase direct TCP sockets: **`0`**
  - `app` phase direct `undici` requests to routed hosts: **`0`**
  - **APP-Phase Verdict**: **`PASS` (`0` bypasses across all 35+ live BNB Chain RPC calls)**
- **Negative Tripwire Verification (Simulated Clearnet Leak)**:
  - Test action: `Simulated direct native fetch() leak to https://bsc-dataseed.bnbchain.org`
  - Detector outcome: **`PASS_TRIPWIRE_CAUGHT_LEAK`** (`detected=True`, captured host=`bsc-dataseed.bnbchain.org`, `undici_channel_hits=1`, `socket_channel_hits=1`, CI exit code on leak=`1`).

### 3.2 Python SDK Fail-Closed Enforcement (`StrictMixnetTransport` + `BypassGuard`)
1. **Remote-DNS-Only Proxy Guard (`validate_proxy_url`)**: Rejects `socks5://` with `DnsLeakError`, requiring `socks5h://` (or loopback `nym-bridge`), and sets `session.trust_env = False` so OS/environment proxies can never override routing.
2. **HTTPS-Only Exit Guard (`validate_destination_url`)**: Rejects plain `http://` destinations with `PlaintextExitError` because exit gateways can inspect unencrypted HTTP.
3. **Pre-Flight IP Canary (`verify_canary`)**: Before any wallet address, balance query, or signed tx leaves the machine, queries the IP echo service over mixnet and raises `MixnetBypassError` if `exit_ip == clearnet_baseline_ip` or if the tunnel is unreachable (`MixnetUnavailableError` — zero silent clearnet fallback).
4. **In-Process Socket & DNS Leak Hook (`SocketLeakGuard`)**: Wraps `socket.getaddrinfo` and `socket.create_connection` to intercept and block any direct OS DNS lookup or TCP socket to routed BNB hosts (`bsc-dataseed.bnbchain.org`, etc.).

### 3.3 Browser Static Console Enforcement (Leak Guard + Strict CSP)
- **Page-Level Leak Guard (`docs/index.html`)**: Wraps `window.fetch` and `XMLHttpRequest.prototype.open` at page startup, logging unconditionally even when privacy mode is toggled and blocking direct requests to routed BNB RPC hosts.
- **Content Security Policy (`<meta http-equiv="Content-Security-Policy">`)**:
  ```http
  default-src 'self';
  connect-src 'self' wss: https://validator.nymtech.net;
  worker-src 'self' blob:;
  ```
  Routed BNB RPC hosts (`bsc-dataseed.bnbchain.org`, `bsc-testnet-dataseed.bnbchain.org`, `opbnb-mainnet-rpc.bnbchain.org`) are **deliberately omitted from `connect-src`**, so the browser engine itself blocks any direct clearnet RPC bypass while allowing `smolmix-wasm` WebSockets (`wss:`) and Nym directory bootstrap (`validator.nymtech.net`).

---

## Part 4 — Real BNB Chain RPC Latency Benchmarks (WITH vs. WITHOUT Nym Mixnet)

Per Nym's official Routing Report Part 4 specification, **one-time tunnel setup** and **cold first-request per host** (tunneled DNS + TCP + TLS handshake) are reported separately from **warm steady-state RPC latency** (`5` iterations per flow, full Poisson mixing and cover traffic **enabled**).

### 4.1 Tunnel Setup & Cold First-Request Overhead (One-Time per Session)
- **Nym Mixnet Tunnel Bootstrap (`setupMixTunnel({ forceTls: true })`)**: **`17174.8 ms`** *(within Nym's documented 4–30s expected range for fresh ephemeral identity + 3-hop Sphinx registration + IPR handshake)*

| Target BNB Chain RPC Host | Cold Probe Method | Live RPC Response | Cold First-Request Latency (DNS + TCP + TLS via Nym) |
|---|---|---|---|
| `bsc-dataseed.bnbchain.org` | `eth_chainId` | `0x38` | **12583.3 ms** |
| `bsc-testnet-dataseed.bnbchain.org` | `eth_chainId` | `0x61` | **13011.3 ms** |
| `opbnb-mainnet-rpc.bnbchain.org` | `eth_chainId` | `0xcc` | **12339.2 ms** |

### 4.2 Warm Steady-State Latency Comparison — 7 Real BNB Chain RPC Flows

| BNB Chain Flow | Chain ID | Clearnet `p50` / `p95` (min–max) | Nym Mixnet `p50` / `p95` (min–max) | Mixnet Overhead (`p50`) | Sample Live Mixnet Result |
|---|---|---|---|---|---|
| BSC Mainnet — eth_chainId | `56` | **226.8** / 227 ms (220.3–227) | **1495.9** / 4110.7 ms (1301.1–4760.5) | +1269.1 ms (6.6x) | `0x38` |
| BSC Mainnet — eth_blockNumber | `56` | **238.7** / 355.9 ms (222.6–378) | **1353.8** / 1660.3 ms (1096.6–1722.6) | +1115.1 ms (5.67x) | `0x86de49f` |
| BSC Mainnet — eth_gasPrice | `56` | **227.2** / 563.7 ms (221.1–647.8) | **1383.1** / 1672.2 ms (1174.2–1691.5) | +1155.9 ms (6.09x) | `0x2faf080` |
| BSC Mainnet — eth_getBalance (System Vault) | `56` | **222.7** / 225.9 ms (222.4–226.5) | **1491.5** / 1618.8 ms (1277.7–1648.2) | +1268.8 ms (6.7x) | `0xd2703269…a26797` |
| BSC Mainnet — eth_call BEP-20 USDT totalSupply() | `56` | **223.9** / 232 ms (220.2–232.6) | **1664.6** / 2079.5 ms (1335.4–2137.6) | +1440.7 ms (7.43x) | 9,184,991,531 USDT (`0x…f78dd7d8`) |
| BSC Testnet (Chain 97) — eth_blockNumber | `97` | **236.6** / 315.7 ms (223.6–335.4) | **1475.4** / 2851 ms (1218.6–3116.6) | +1238.8 ms (6.24x) | `0x8f927d7` |
| opBNB Mainnet (Chain 204) — eth_chainId | `204` | **237.6** / 577.7 ms (227.6–661.8) | **1369.9** / 1637.1 ms (1182.7–1697.4) | +1132.3 ms (5.77x) | `0xcc` |

### 4.3 Live BEP-20 Contract Read Verified Over Nym Mixnet
- **Contract**: Official BSC-USD / USDT (`0x55d398326f99059fF775485246999027B3197955`) on **BSC Mainnet (chainId 56)**
- **Decoded via `eth_call` over Nym**: `symbol() = "USDT"`, `decimals() = 18`, `totalSupply() = 9,184,991,531 USDT`

---

## How to Reproduce This Report Independently

```bash
# 1. Install the official Nym v3 SDK (Node.js >= 22.17 or >= 24.2 required)
cd node_client && npm install

# 2. Run the live Nym Mainnet benchmark & bypass verifier
node run_live_benchmark.mjs

# 3. Regenerate ROUTING_REPORT.md from proofs/live_routing_benchmark.json
cd .. && python -m mixcloak report

# 4. Run the full automated Python security & EIP-155 test suite
pytest -v
```
