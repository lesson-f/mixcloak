# MixCloak — Nym Mixnet Privacy Shield for BNB Chain Wallets, dApps & AI Agents

[![BNB Privacy Hackathon — Nym Track](https://img.shields.io/badge/BNB%20Privacy%20Hackathon-Nym%20Track-10b981?style=flat-square)](#)
[![Live Nym Mainnet Verified](https://img.shields.io/badge/Nym%20Mainnet-Verified%20Live%20Proof-f0b90b?style=flat-square)](ROUTING_REPORT.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue?style=flat-square)](LICENSE)

**MixCloak** is a fail-closed network-layer privacy shield, shielded BNB Chain RPC wallet/agent SDK (Python + Node.js/TypeScript), and live interactive Routing Auditor built for the **BNB Privacy Hackathon — Nym Track (`Nym — Network Privacy for Wallets, Apps and Agents`)**.

- **Live Static Privacy Console (GitHub Pages)**: `https://lesson-f.github.io/mixcloak/` (100% self-hosted static app under `docs/`, zero third-party CDNs, CSP-enforced)
- **Full 4-Part Official Routing Report**: [`ROUTING_REPORT.md`](ROUTING_REPORT.md)
- **Raw Machine-Verifiable Live Proof**: [`proofs/live_routing_benchmark.json`](proofs/live_routing_benchmark.json)
- **Architecture & Threat Model**: [`ARCHITECTURE.md`](ARCHITECTURE.md)

---

## Real Live Nym Mainnet Verification Snapshot

Every metric below was captured from an **actual live Nym Mainnet execution** using `@nymproject/mix-fetch@3.1.2` (`@nymproject/mix-tunnel@0.3.7` / `smolmix-wasm`) with **full 3-hop Sphinx mixing, Poisson delays, and cover traffic enabled** — zero mocked latency or fabricated IPs:

| Verification Check | Measured Live Result |
|---|---|
| **Execution Mode** | `LIVE_NYM_MAINNET` (Node.js `v24.14.1`, `forceTls: true`, full cover traffic) |
| **Tunnel Bootstrap (`setupMixTunnel`)** | **`17,174.8 ms`** (auto-discovered `626` IPR candidates; registered with `wss://gw-us-02.nym.aethergate.org:9001/`) |
| **Source IP — Direct Clearnet (`api.ipify.org`)** | `203.0.113.7` *(RFC 5737 redacted; sha256 prefix `81e6179d364d`)* |
| **Source IP — Via Nym Mixnet (`api.ipify.org`)** | **`185.100.86.107`** (`ips_differ = true`) |
| **Official Nym Directory Cross-Check (`validator.nymtech.net`)** | **EXACT MATCH** across `885` mainnet nodes → **Node `#2895` (`exit-node.finland-2.nym.cat`, FI, `exit_ipr=true`)** |
| **Node.js `net.client.socket` + `undici` Bypass Audit (`app` phase)** | **`PASS` — `0` direct sockets, `0` clearnet bypasses across 35+ BNB RPC calls** |
| **Negative Tripwire Test (Simulated Direct Leak)** | **`PASS_TRIPWIRE_CAUGHT_LEAK`** — caught direct `fetch()` to `bsc-dataseed.bnbchain.org` (`exit_code = 1`) |
| **Warm Steady-State BSC Mainnet `eth_blockNumber` (`p50`)** | Clearnet `238.7 ms` vs. Nym Mixnet **`1,353.8 ms`** (live head `0x86de49f`) |
| **Warm Steady-State BEP-20 USDT `eth_call` (`p50`)** | Clearnet `223.9 ms` vs. Nym Mixnet **`1,664.6 ms`** (decoded `USDT`, `18` decimals, `9,184,991,531` supply) |
| **Multi-Chain BNB Stack Verified Live Over Nym** | **BSC Mainnet (`56`)**, **BSC Testnet (`97`)**, and **opBNB Mainnet (`204`)** |
| **Automated Pytest Suite** | **`45 / 45` PASSED** (EIP-155 official vector, Keccak-256, BEP-20 ABI, DNS-leak block, redirect/SSRF/CSRF/XSS guards, fail-closed transport, live proof schema) |

---

## Hackathon Rubric Alignment

1. **Network-Flow Coverage (30%)**: Complete outbound flow matrix in [`ROUTING_REPORT.md`](ROUTING_REPORT.md#part-1--complete-outbound-network-flow-coverage) and `mixcloak/config.py` (`FlowRegistry`). All BSC Mainnet/Testnet/opBNB RPCs, BEP-20 calls, IP canary, and DNS route through Nym; only Nym's 2 mandatory tunnel flows (`validator.nymtech.net` topology + `wss://` entry gateway) and opt-in benchmark baseline touch clearnet.
2. **Required Routing Report (25%)**: All 4 official Nym Routing Report parts delivered in [`ROUTING_REPORT.md`](ROUTING_REPORT.md): outbound flows, live source-IP comparison verified against `validator.nymtech.net`, 3-layer automated bypass check (Node `net.client.socket` + Python `SocketLeakGuard` + Browser CSP/leak guard), and `p50`/`p95`/`min`/`max` latency benchmarks across **7 real BNB Chain RPC flows**.
3. **End-to-End BNB Chain Functionality (25%)**: Working Python SDK (`BNBPrivacyAgent`), CLI (`python -m mixcloak`), offline EIP-155 transaction signer (`EIP155Signer`), BEP-20 ABI codec (`BEP20ABI`), localhost Nym bridge (`node_client/mixcloak_bridge.mjs`), `ethers`/`viem`/`anon-rpc` adapter (`node_client/bnb_ethers_adapter.mjs`), and interactive GitHub Pages Console (`docs/`).
4. **Use of BNB Stack (20%)**: Official `bnbchain.org` JSON-RPC endpoints for BSC Mainnet (`56`), BSC Testnet (`97`), opBNB Mainnet (`204`), and opBNB Testnet (`5611`), live BEP-20 USDT verification, EIP-155 signing for all BNB chain IDs, and strict scope compliance (zero MEV swaps, grid trading, bulk uploads, or B402 flows).

---

## Repository Layout

```text
bnb_nym/
├── mixcloak/                     # Python Privacy SDK & BNB Shielded Agent
│   ├── config.py                 # BNB Chain presets, flow catalog, startup logger
│   ├── bypass_guard.py           # SocketLeakGuard, DNS/HTTPS guards, IP canary, FlowRegistry
│   ├── transport.py              # StrictMixnetTransport (nym-bridge & socks5h://, fail-closed)
│   ├── crypto_eip155.py          # Pure-Python Keccak-256, secp256k1, RFC 6979, RLP, EIP-155, BEP-20 ABI
│   ├── bnb_agent.py              # BNBPrivacyAgent (BSC Mainnet/Testnet/opBNB RPCs + local signing)
│   ├── benchmark.py              # Reproducible ROUTING_REPORT.md generator from live JSON proofs
│   └── cli.py                    # CLI (`python -m mixcloak audit|query|bep20|sign-tx|bypass-test|report`)
├── node_client/                  # Official Nym v3 SDK (@nymproject/mix-fetch@3.1.2)
│   ├── run_live_benchmark.mjs    # Live Nym Mainnet verifier + 7-flow BNB benchmark + bypass tripwire
│   ├── mixcloak_bridge.mjs       # Localhost-only (127.0.0.1) HTTP-to-Nym bridge with bypass monitor
│   └── bnb_ethers_adapter.mjs    # ethers v6 / viem / EF anon-rpc drop-in adapter
├── proofs/
│   └── live_routing_benchmark.json  # Raw real live Nym Mainnet benchmark & directory proof
├── web/ & docs/                  # Self-hosted CSP-enforced GitHub Pages Privacy Console
├── tests/
│   └── test_mixcloak.py          # 45 automated pytest security, crypto & proof verification tests
├── ROUTING_REPORT.md             # Complete 4-part Nym Routing Report
├── ARCHITECTURE.md               # Architecture, threat model & security invariants
└── LICENSE                       # MIT License
```

---

## Quickstart

### 1. Run Automated Security, Crypto & Live-Proof Tests
```bash
pip install -r requirements.txt
pytest -v
python -m mixcloak bypass-test
```

### 2. Reproduce Live Nym Mainnet Proof & Routing Report
Requires Node.js `>= 22.17.0` or `>= 24.2.0` (for full `net.client.socket` bypass diagnostics):
```bash
cd node_client
npm install
node run_live_benchmark.mjs
cd ..
python -m mixcloak report
```

### 3. Use the Shielded BNB Privacy Agent (Python + Local Nym Bridge)
```bash
# Terminal 1: Start the localhost-only Nym mix-fetch bridge (127.0.0.1:18490)
cd node_client && node mixcloak_bridge.mjs

# Terminal 2: Query BSC Mainnet / BEP-20 strictly over Nym mixnet
python -m mixcloak --network bsc_mainnet query --address 0x0000000000000000000000000000000000001000
python -m mixcloak --network bsc_mainnet bep20 --token USDT
```

### 4. Or Use Standalone Rust `nym-socks5-client` (`socks5h://`)
```bash
# MixCloak enforces socks5h:// (remote DNS) and rejects plain socks5:// with DnsLeakError
python -m mixcloak --mode socks5h --socks5h-url socks5h://127.0.0.1:1080 --network bsc_testnet query
```

---

## Author & License
Built by **LessonF** (`lesson-f`) under the [MIT License](LICENSE).
