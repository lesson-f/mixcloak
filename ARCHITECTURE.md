# MixCloak Architecture & Threat Model

## 1. Problem Statement — Network-Layer Metadata Leakage on BNB Chain

Even when users practice good on-chain hygiene, standard BNB Smart Chain (BSC) and opBNB wallets, dApps, and AI agents expose sensitive metadata on every JSON-RPC call:

1. **IP-to-Wallet Linkage**: Every `eth_getBalance`, `eth_call` (`balanceOf`), `eth_getTransactionCount`, and `eth_sendRawTransaction` directly reveals the user's real IP address to RPC providers (`bsc-dataseed.bnbchain.org`, NodeReal, Ankr, etc.).
2. **ISP & DNS Surveillance**: Standard DNS lookups and TLS SNI handshakes reveal when and which BNB Chain endpoints a user queries.
3. **Timing & Traffic Correlation**: Simple single-hop VPNs or HTTPS proxies do not defend against global passive observers correlating packet sizes and inter-arrival times between a user's wallet and mempool propagation.
4. **Silent Fail-Open Regressions**: Many privacy integrations quietly fall back to clearnet when a proxy restarts, an environment variable overrides proxy settings, or a library invokes native `fetch()` / `socket.getaddrinfo()` directly.

**MixCloak** eliminates these leaks for BNB Chain wallets, dApps, and AI agents by routing 100% of BNB Chain RPC traffic through the **Nym Mixnet** with **defense-in-depth fail-closed bypass guards**.

---

## 2. High-Level System Architecture

```text
+-----------------------------------------------------------------------------+
|  BNB Chain Wallet / AI Agent / dApp (Python SDK, CLI, Node.js, Browser)     |
|  - Offline EIP-155 Signer (secp256k1 + RFC 6979 + Keccak-256 + RLP)         |
|  - BEP-20 ABI Encoder / Decoder (symbol, decimals, balanceOf, transfer)     |
+--------------------------------------+--------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
|  MixCloak Privacy & Enforcement Layer                                       |
|  1. Unconditional Startup Config Logger (logs even when privacy_enabled=0)  |
|  2. StrictMixnetTransport (trust_env=False, HTTPS-only, bounded concurrency)|
|  3. Pre-Flight IP Canary (verifies exit_ip != clearnet_ip BEFORE any RPC)   |
|  4. Multi-Layer BypassGuard:                                                |
|     - Node.js: net.client.socket + undici:request:create diagnostics        |
|     - Python:  SocketLeakGuard (socket.getaddrinfo + create_connection)     |
|     - Browser: window.fetch / XHR leak guard + strict CSP connect-src       |
+-------------------+------------------------------------+--------------------+
                    | (Primary: nym-bridge / JS)         | (Alt: socks5h://)
                    v                                    v
+--------------------------------------+  +-----------------------------------+
| @nymproject/mix-fetch@3.1.2          |  | nym-socks5-client (Rust binary)   |
| @nymproject/mix-tunnel@0.3.7         |  | --use-reply-surbs true            |
| smolmix-wasm + smoltcp + rustls TLS  |  | Remote DNS only (socks5h://)      |
+-------------------+------------------+  +------------------+----------------+
                    |                                        |
                    +-------------------+--------------------+
                                        |
                                        v
      [Clearnet Exception #1]  https://validator.nymtech.net (topology & IPR)
      [Clearnet Exception #2]  wss://<entry-gateway>:9001    (Sphinx packets)
                                        |
                                        v
+-----------------------------------------------------------------------------+
|                 NYM MAINNET MIXNET (3 Independent Mix Layers)               |
|    Entry Gateway -> Mix Layer 1 -> Mix Layer 2 -> Mix Layer 3 -> IPR Exit   |
|    - Layered Sphinx packet encryption                                       |
|    - Poisson-distributed per-hop mixing delays                              |
|    - Continuous cover traffic (loop + dummy packets)                        |
|    - End-to-end TLS terminates inside client WASM/client -> destination     |
+--------------------------------------+--------------------------------------+
                                       |  Exits at Nym IPR Gateway IP
                                       |  (e.g., 185.100.86.107, Node #2895 FI)
                                       v
+-----------------------------------------------------------------------------+
|  Official BNB Chain JSON-RPC Endpoints (HTTPS / TLS 1.3)                    |
|  - BSC Mainnet  (chainId 56)   : https://bsc-dataseed.bnbchain.org          |
|  - BSC Testnet  (chainId 97)   : https://bsc-testnet-dataseed.bnbchain.org  |
|  - opBNB Mainnet(chainId 204)  : https://opbnb-mainnet-rpc.bnbchain.org     |
|  - opBNB Testnet(chainId 5611) : https://opbnb-testnet-rpc.bnbchain.org     |
+-----------------------------------------------------------------------------+
```

---

## 3. Core Security Invariants

| Invariant | Mechanism | Failure Mode |
|---|---|---|
| **No Plaintext Exit Exposure** | `validate_destination_url(..., require_https=True)` + `setupMixTunnel({ forceTls: true })` | Raises `PlaintextExitError` before sending any bytes |
| **No Local OS DNS Leaks** | `socks5h://` enforced (`socks5://` rejected); DoH inside `smolmix-wasm`; `SocketLeakGuard` wraps `socket.getaddrinfo` | Raises `DnsLeakError` immediately |
| **No Environment Proxy Hijack** | `requests.Session.trust_env = False` | Ignores `HTTP_PROXY`/`HTTPS_PROXY` in Python transport |
| **No Silent Clearnet Fallback** | Fail-closed `StrictMixnetTransport`; catches bridge/SOCKS errors without clearnet retry | Raises `MixnetUnavailableError` |
| **Pre-Flight Exit Isolation** | Queries IP echo service over mixnet before first RPC; rejects HTML errors & clearnet IP matches | Raises `MixnetBypassError` |
| **Unconditional Audit Visibility** | `log_startup_config()` and `onLeak()` run regardless of `privacy_enabled` flag | Prevents "disabled" vs "never ran" ambiguity |
| **Private Key Containment** | Pure-Python `EIP155Signer` signs offline using RFC 6979 deterministic ECDSA + EIP-2 low-`s` | Keys never leave process memory |

---

## 4. Compatibility with Ethereum Foundation `anon-rpc` & JS Wallet Stack

`node_client/bnb_ethers_adapter.mjs` exposes:
- **`strictBnbMixFetch`** for `viem` / native `fetch`-based BSC & opBNB clients
- **`strictEthersGetUrl`** wrapping `@nymproject/mix-fetch`'s `mixGetUrl` for `ethers` v6 `JsonRpcProvider`
- **`NYM_ANON_RPC_SPECIFIER`** (`0x3aCD9742C68F6d993066Ae25533e09b9e1f60eD0`) for wallets implementing the Ethereum Foundation `anon-rpc` hash-pinned sandboxed worker standard

---

## 5. Threat Model Boundaries & Explicit Scope Compliance

- **What MixCloak Protects Against**: RPC provider IP/wallet profiling, ISP/local-resolver DNS surveillance, entry-gateway destination observation, passive timing correlation across hops, and accidental clearnet fallback bugs in developer code.
- **What MixCloak Does NOT Claim to Solve**:
  - On-chain transaction graph analysis or plaintext balances/amounts (orthogonal to network-layer anonymity; pairs naturally with on-chain shielded/FHE protocols).
  - Compromised local device/OS or malicious browser extensions outside the page CSP.
  - Latency-critical MEV arbitrage, high-frequency grid trading, bulk file uploads, or B402 merchant-to-facilitator flows (explicitly out of scope for mixnet transport per Nym & BNB Privacy Hackathon guidelines).
