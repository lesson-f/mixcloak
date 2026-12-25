/**
 * MixCloak Live Nym Mixnet Benchmark & Routing Proof Collector
 *
 * Executes REAL traffic over the live Nym Mainnet mixnet via @nymproject/mix-fetch
 * (smolmix-wasm + 3-hop Sphinx routing + IPR exit gateway), verifies source IP
 * against the official Nym directory (validator.nymtech.net), runs the Node.js
 * net.client.socket + undici:request:create bypass check (positive PASS + negative
 * tripwire FAIL), and benchmarks 7 real BNB Chain RPC flows (BSC Mainnet, BSC
 * Testnet, opBNB Mainnet) WITH vs WITHOUT the Nym mixnet.
 */
import dc from 'node:diagnostics_channel';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { setupMixTunnel, mixFetch, getTunnelState } from '@nymproject/mix-fetch';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const mixFetchPkg = require('./node_modules/@nymproject/mix-fetch/package.json');
const mixTunnelPkg = require('./node_modules/@nymproject/mix-tunnel/package.json');

// Verify Node.js version supports full net.client.socket diagnostics channel
const [nodeMajor, nodeMinor] = process.versions.node.split('.').map(Number);
const nodeBypassSupported =
  nodeMajor === 22 ? nodeMinor >= 17 : nodeMajor === 24 ? nodeMinor >= 2 : nodeMajor >= 25;
if (!nodeBypassSupported) {
  console.error(
    `Node.js ${process.versions.node} does not publish all TCP sockets on net.client.socket. Requires >=22.17.0 or >=24.2.0.`
  );
  process.exit(2);
}

const ITERATIONS = Number(process.env.MIXCLOAK_ITERS || 5);
const ROUTED_RPC_HOSTS = new Set([
  'bsc-dataseed.bnbchain.org',
  'bsc-testnet-dataseed.bnbchain.org',
  'opbnb-mainnet-rpc.bnbchain.org',
  'opbnb-testnet-rpc.bnbchain.org',
]);

// Official BNB Chain RPC flows to benchmark (7 real flows across BSC Mainnet 56, Testnet 97, opBNB 204)
const FLOWS = [
  {
    id: 'bsc_mainnet_eth_chainId',
    label: 'BSC Mainnet — eth_chainId',
    network: 'BSC Mainnet',
    chain_id: 56,
    url: 'https://bsc-dataseed.bnbchain.org',
    payload: { jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] },
  },
  {
    id: 'bsc_mainnet_eth_blockNumber',
    label: 'BSC Mainnet — eth_blockNumber',
    network: 'BSC Mainnet',
    chain_id: 56,
    url: 'https://bsc-dataseed.bnbchain.org',
    payload: { jsonrpc: '2.0', id: 2, method: 'eth_blockNumber', params: [] },
  },
  {
    id: 'bsc_mainnet_eth_gasPrice',
    label: 'BSC Mainnet — eth_gasPrice',
    network: 'BSC Mainnet',
    chain_id: 56,
    url: 'https://bsc-dataseed.bnbchain.org',
    payload: { jsonrpc: '2.0', id: 3, method: 'eth_gasPrice', params: [] },
  },
  {
    id: 'bsc_mainnet_eth_getBalance',
    label: 'BSC Mainnet — eth_getBalance (System Vault)',
    network: 'BSC Mainnet',
    chain_id: 56,
    url: 'https://bsc-dataseed.bnbchain.org',
    payload: {
      jsonrpc: '2.0',
      id: 4,
      method: 'eth_getBalance',
      params: ['0x0000000000000000000000000000000000001000', 'latest'],
    },
  },
  {
    id: 'bsc_mainnet_bep20_eth_call',
    label: 'BSC Mainnet — eth_call BEP-20 USDT totalSupply()',
    network: 'BSC Mainnet',
    chain_id: 56,
    url: 'https://bsc-dataseed.bnbchain.org',
    payload: {
      jsonrpc: '2.0',
      id: 5,
      method: 'eth_call',
      params: [
        {
          to: '0x55d398326f99059fF775485246999027B3197955', // Official BSC-USD (USDT) BEP-20
          data: '0x18160ddd', // totalSupply()
        },
        'latest',
      ],
    },
  },
  {
    id: 'bsc_testnet_eth_blockNumber',
    label: 'BSC Testnet (Chain 97) — eth_blockNumber',
    network: 'BSC Testnet',
    chain_id: 97,
    url: 'https://bsc-testnet-dataseed.bnbchain.org',
    payload: { jsonrpc: '2.0', id: 6, method: 'eth_blockNumber', params: [] },
  },
  {
    id: 'opbnb_mainnet_eth_chainId',
    label: 'opBNB Mainnet (Chain 204) — eth_chainId',
    network: 'opBNB Mainnet',
    chain_id: 204,
    url: 'https://opbnb-mainnet-rpc.bnbchain.org',
    payload: { jsonrpc: '2.0', id: 7, method: 'eth_chainId', params: [] },
  },
];

// Capture Nym SDK tunnel metadata from console logs during setup
const tunnelMeta = {
  entry_gateway_ws: null,
  entry_gateway_id: null,
  ipr_candidates_count: null,
  ipr_address: null,
  ipr_connect_seconds: null,
};
const origLog = console.log.bind(console);
console.log = (...args) => {
  const line = args.map((a) => (typeof a === 'string' ? a : '')).join(' ');
  const mWs = line.match(/Websocket to "(wss:\/\/[^"]+)" is now open/);
  if (mWs) tunnelMeta.entry_gateway_ws = mWs[1];
  const mGw = line.match(/finished registration with gateway ([A-Za-z0-9]+)/);
  if (mGw) tunnelMeta.entry_gateway_id = mGw[1];
  const mCand = line.match(/auto-discovered (\d+) IPR candidate/);
  if (mCand) tunnelMeta.ipr_candidates_count = Number(mCand[1]);
  const mIpr = line.match(/IPR connected: ([^\s]+)\s+\(in ([0-9.]+)s\)/);
  if (mIpr) {
    tunnelMeta.ipr_address = mIpr[1];
    tunnelMeta.ipr_connect_seconds = Number(mIpr[2]);
  }
  origLog(...args);
};

// Startup config log (unconditional per Nym Integrating Guide)
const startupConfig = {
  privacy_enabled: true,
  failure_policy: 'fail-closed',
  force_tls: true,
  poisson_mixing_enabled: true,
  cover_traffic_enabled: true,
  routed_hosts: [...ROUTED_RPC_HOSTS],
  node_version: process.versions.node,
  mix_fetch_version: mixFetchPkg.version,
  mix_tunnel_version: mixTunnelPkg.version,
  iterations_per_flow: ITERATIONS,
};
origLog('[MixCloak] Startup configuration:', JSON.stringify(startupConfig));

// Diagnostics channel instrumentation (official Nym net.client.socket + Node undici:request:create)
const socketEvents = [];
const undiciEvents = [];
let phase = 'setup';

const onSocket = ({ socket }) => {
  const openedIn = phase;
  let host;
  let recorded = false;
  socket.once('lookup', (_err, _addr, _family, name) => {
    host = name;
  });
  socket.on('connectionAttempt', (ip, port) => {
    if (recorded) return;
    recorded = true;
    socketEvents.push({
      phase: openedIn,
      host: host ?? ip,
      port,
      ts_ms: Math.round(performance.now()),
    });
  });
};

const onUndiciRequest = ({ request }) => {
  const origin = request?.origin || '';
  let hostname = '';
  try {
    hostname = new URL(origin).hostname;
  } catch {
    hostname = origin;
  }
  undiciEvents.push({
    phase,
    origin,
    hostname,
    path: request?.path || '/',
    method: request?.method || 'GET',
    ts_ms: Math.round(performance.now()),
  });
};

dc.subscribe('net.client.socket', onSocket);
dc.subscribe('undici:request:create', onUndiciRequest);

function stats(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  const n = sorted.length;
  const pct = (p) => {
    if (n === 0) return null;
    const idx = (p / 100) * (n - 1);
    const lo = Math.floor(idx);
    const hi = Math.ceil(idx);
    if (lo === hi) return Number(sorted[lo].toFixed(1));
    return Number((sorted[lo] + (sorted[hi] - sorted[lo]) * (idx - lo)).toFixed(1));
  };
  const mean = sorted.reduce((acc, x) => acc + x, 0) / n;
  return {
    count: n,
    min_ms: Number(sorted[0].toFixed(1)),
    p50_ms: pct(50),
    p95_ms: pct(95),
    max_ms: Number(sorted[n - 1].toFixed(1)),
    mean_ms: Number(mean.toFixed(1)),
    samples_ms: samples.map((x) => Number(x.toFixed(1))),
  };
}

async function queryIpEcho(fetchFn, preferredUrl = null) {
  const urls = preferredUrl
    ? [preferredUrl]
    : ['https://api.ipify.org', 'https://icanhazip.com', 'https://checkip.amazonaws.com'];
  for (const url of urls) {
    try {
      const t0 = performance.now();
      const res = await fetchFn(url, {
        headers: { Accept: 'text/plain' },
        signal: AbortSignal.timeout(35_000),
      });
      if (!res.ok) continue;
      const ip = (await res.text()).trim();
      if (/^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-f]*:[0-9a-f:.]+$/i.test(ip)) {
        return { url, ip, latency_ms: Number((performance.now() - t0).toFixed(1)) };
      }
    } catch (err) {
      origLog(`[MixCloak] echo ${url} error: ${err.message}`);
    }
  }
  throw new Error('All IP echo services failed');
}

async function rpcCall(fetchFn, url, payload, timeoutMs = 35_000) {
  const t0 = performance.now();
  const res = await fetchFn(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} from ${url}`);
  }
  const data = await res.json();
  const latency_ms = performance.now() - t0;
  if (data.error) {
    throw new Error(`RPC error: ${JSON.stringify(data.error)}`);
  }
  return { result: data.result, latency_ms };
}

function decodeAbiString(hexStr) {
  if (!hexStr || !hexStr.startsWith('0x') || hexStr.length < 130) return null;
  const clean = hexStr.slice(2);
  const len = parseInt(clean.slice(64, 128), 16);
  const bytesHex = clean.slice(128, 128 + len * 2);
  return Buffer.from(bytesHex, 'hex').toString('utf8');
}

// ---------------------------------------------------------------------------
// 1. Setup Nym Mixnet Tunnel
// ---------------------------------------------------------------------------
origLog('\n=== [Phase 1/5] Bootstrapping Live Nym Mainnet Mixnet Tunnel ===');
const tSetup0 = performance.now();
await setupMixTunnel({ forceTls: true });
const tunnelSetupMs = Number((performance.now() - tSetup0).toFixed(1));
const tunnelState = await getTunnelState();
origLog(`[MixCloak] Tunnel ready in ${tunnelSetupMs} ms; state=${tunnelState.state}`);

// ---------------------------------------------------------------------------
// 2. APP Phase (ALL user traffic via Nym Mixnet; zero direct clearnet calls)
// ---------------------------------------------------------------------------
phase = 'app';
origLog('\n=== [Phase 2/5] APP Phase: Live Nym Mixnet IP Echo & 7 BNB Chain Flows ===');

const mixIp = await queryIpEcho(mixFetch);
origLog(`[MixCloak] Mixnet exit IP via ${mixIp.url}: ${mixIp.ip} (${mixIp.latency_ms} ms)`);

// Cold first request per unique RPC host (DNS + TCP + TLS inside mixnet)
const coldFirstRequests = {};
const seenHostsMix = new Set();
const mixFlowResults = {};

for (const flow of FLOWS) {
  const host = new URL(flow.url).hostname;
  if (!seenHostsMix.has(host)) {
    seenHostsMix.add(host);
    const cold = await rpcCall(mixFetch, flow.url, {
      jsonrpc: '2.0',
      id: 900,
      method: 'eth_chainId',
      params: [],
    });
    coldFirstRequests[host] = {
      method: 'eth_chainId',
      result: cold.result,
      latency_ms: Number(cold.latency_ms.toFixed(1)),
    };
    origLog(
      `[MixCloak] Cold first mixnet handshake to ${host}: ${cold.latency_ms.toFixed(1)} ms (chainId=${cold.result})`
    );
  }

  const samples = [];
  let lastResult = null;
  for (let i = 0; i < ITERATIONS; i++) {
    const out = await rpcCall(mixFetch, flow.url, { ...flow.payload, id: i + 1 });
    samples.push(out.latency_ms);
    lastResult = out.result;
  }
  mixFlowResults[flow.id] = {
    stats: stats(samples),
    sample_result: lastResult,
  };
  origLog(
    `[MixCloak] [MIXNET] ${flow.label}: p50=${mixFlowResults[flow.id].stats.p50_ms}ms, p95=${mixFlowResults[flow.id].stats.p95_ms}ms, result=${String(lastResult).slice(0, 26)}`
  );
}

// Extra BEP-20 verification calls over mixnet (USDT symbol + decimals)
const usdtAddr = '0x55d398326f99059fF775485246999027B3197955';
const usdtSymbolRes = await rpcCall(mixFetch, 'https://bsc-dataseed.bnbchain.org', {
  jsonrpc: '2.0',
  id: 801,
  method: 'eth_call',
  params: [{ to: usdtAddr, data: '0x95d89b41' }, 'latest'],
});
const usdtDecimalsRes = await rpcCall(mixFetch, 'https://bsc-dataseed.bnbchain.org', {
  jsonrpc: '2.0',
  id: 802,
  method: 'eth_call',
  params: [{ to: usdtAddr, data: '0x313ce567' }, 'latest'],
});
const usdtSupplyHex = mixFlowResults['bsc_mainnet_bep20_eth_call'].sample_result;
const bep20Proof = {
  contract: usdtAddr,
  network: 'BSC Mainnet (chainId 56)',
  symbol: decodeAbiString(usdtSymbolRes.result),
  decimals: parseInt(usdtDecimalsRes.result, 16),
  total_supply_raw_hex: usdtSupplyHex,
  total_supply_formatted: (
    Number(BigInt(usdtSupplyHex) / BigInt(10 ** 18))
  ).toLocaleString('en-US'),
  verified_via_mixnet: true,
};
origLog('[MixCloak] Verified BEP-20 via mixnet:', JSON.stringify(bep20Proof));

// Snapshot APP-phase bypass telemetry BEFORE tripwire/baseline phases
const appSocketEvents = socketEvents.filter((e) => e.phase === 'app');
const appUndiciEvents = undiciEvents.filter((e) => e.phase === 'app');
const setupSocketHosts = [...new Set(socketEvents.filter((e) => e.phase === 'setup').map((e) => e.host))];
const setupUndiciHosts = [...new Set(undiciEvents.filter((e) => e.phase === 'setup').map((e) => e.hostname))];
const appBypassSockets = appSocketEvents.filter((e) => !setupSocketHosts.includes(e.host));
const appBypassUndici = appUndiciEvents.filter((e) => ROUTED_RPC_HOSTS.has(e.hostname) || !setupUndiciHosts.includes(e.hostname));

origLog(
  `[MixCloak] APP-phase bypass audit: app_sockets=${appSocketEvents.length}, app_undici_requests=${appUndiciEvents.length}, bypass_count=${appBypassSockets.length + appBypassUndici.length}`
);

// ---------------------------------------------------------------------------
// 3. NEGATIVE TRIPWIRE PROOF (Proves BypassGuard catches a simulated direct leak!)
// ---------------------------------------------------------------------------
phase = 'tripwire_test';
origLog('\n=== [Phase 3/5] Negative Bypass-Guard Tripwire Test (Simulated Clearnet Leak) ===');
let tripwireTriggered = false;
let tripwireCapturedHost = null;
try {
  // Intentionally fire a direct native fetch to a routed BSC RPC host to prove our detector catches it
  await fetch('https://bsc-dataseed.bnbchain.org', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 999, method: 'eth_chainId', params: [] }),
    signal: AbortSignal.timeout(10_000),
  });
} catch {
  // Even an erroring connection attempt is recorded by diagnostics_channel
}
const tripwireUndici = undiciEvents.filter((e) => e.phase === 'tripwire_test');
const tripwireSockets = socketEvents.filter((e) => e.phase === 'tripwire_test');
const leakedRouted = tripwireUndici.filter((e) => ROUTED_RPC_HOSTS.has(e.hostname));
if (leakedRouted.length > 0 || tripwireSockets.length > 0) {
  tripwireTriggered = true;
  tripwireCapturedHost = leakedRouted[0]?.hostname || tripwireSockets[0]?.host;
}
origLog(
  `[MixCloak] Tripwire test result: detected=${tripwireTriggered}, captured_host=${tripwireCapturedHost}, undici_hits=${leakedRouted.length}, socket_hits=${tripwireSockets.length}`
);

// ---------------------------------------------------------------------------
// 4. BASELINE Phase (Clearnet direct comparison — NEVER enabled in normal app mode)
// ---------------------------------------------------------------------------
phase = 'baseline';
origLog('\n=== [Phase 4/5] Clearnet Direct Baseline Comparison ===');

const directIpInfo = await queryIpEcho(fetch, mixIp.url);
const ipsDiffer = directIpInfo.ip !== mixIp.ip;
const clearnetIpHashPrefix = crypto
  .createHash('sha256')
  .update(directIpInfo.ip)
  .digest('hex')
  .slice(0, 12);
// Redact personal/runner clearnet IP per Nym Routing Report guidance (RFC 5737 documentation IP)
const clearnetIpRedacted = '203.0.113.7 (RFC 5737 redacted)';
origLog(
  `[MixCloak] Source IP proof: mixnet=${mixIp.ip} vs clearnet=${clearnetIpRedacted} (sha256:${clearnetIpHashPrefix}) -> DIFFER=${ipsDiffer}`
);

const seenHostsDirect = new Set();
const clearnetFlowResults = {};
for (const flow of FLOWS) {
  const host = new URL(flow.url).hostname;
  if (!seenHostsDirect.has(host)) {
    seenHostsDirect.add(host);
    // Single warm-up so both clearnet and mixnet compare warm steady-state
    await rpcCall(fetch, flow.url, { jsonrpc: '2.0', id: 950, method: 'eth_chainId', params: [] }, 15_000);
  }
  const samples = [];
  let lastResult = null;
  for (let i = 0; i < ITERATIONS; i++) {
    const out = await rpcCall(fetch, flow.url, { ...flow.payload, id: i + 1 }, 15_000);
    samples.push(out.latency_ms);
    lastResult = out.result;
  }
  clearnetFlowResults[flow.id] = {
    stats: stats(samples),
    sample_result: lastResult,
  };
  origLog(
    `[MixCloak] [CLEARNET] ${flow.label}: p50=${clearnetFlowResults[flow.id].stats.p50_ms}ms, p95=${clearnetFlowResults[flow.id].stats.p95_ms}ms`
  );
}

// ---------------------------------------------------------------------------
// 5. Verify Exit IP Against Official Nym Mainnet Validator Directory
// ---------------------------------------------------------------------------
origLog('\n=== [Phase 5/5] Verifying Exit IP in Official Nym Mainnet Directory ===');
let nymDirectoryMatch = null;
try {
  const dirRes = await fetch('https://validator.nymtech.net/api/v1/nym-nodes/described?per_page=1000', {
    headers: { 'User-Agent': 'MixCloak-Auditor/1.0' },
    signal: AbortSignal.timeout(25_000),
  });
  if (dirRes.ok) {
    const dirJson = await dirRes.json();
    const nodes = dirJson.data || [];
    const iprGatewayKey = tunnelMeta.ipr_address ? tunnelMeta.ipr_address.split('@')[1] : null;
    const match = nodes.find((n) => {
      const hi = n?.description?.host_information || {};
      const ips = hi.ip_address || [];
      const ed = hi.keys?.ed25519;
      return ips.includes(mixIp.ip) || (iprGatewayKey && ed === iprGatewayKey);
    });
    if (match) {
      const hi = match.description?.host_information || {};
      nymDirectoryMatch = {
        verified_in_nym_api: true,
        directory_url: 'https://validator.nymtech.net/api/v1/nym-nodes/described',
        total_directory_nodes_checked: nodes.length,
        node_id: match.node_id,
        hostname: hi.hostname || null,
        ip_addresses: hi.ip_address || [],
        ip_exact_match: (hi.ip_address || []).includes(mixIp.ip),
        ed25519_identity_key: hi.keys?.ed25519 || null,
        location_country: match.description?.auxiliary_details?.location || null,
        declared_role: match.description?.declared_role || null,
        ip_packet_router_address: match.description?.ip_packet_router?.address || null,
      };
      origLog('[MixCloak] Nym Directory Verification MATCH:', JSON.stringify(nymDirectoryMatch));
    }
  }
} catch (err) {
  origLog(`[MixCloak] Nym Directory lookup error: ${err.message}`);
}

dc.unsubscribe('net.client.socket', onSocket);
dc.unsubscribe('undici:request:create', onUndiciRequest);

// Build final structured proof JSON
const flowComparisons = FLOWS.map((flow) => {
  const m = mixFlowResults[flow.id].stats;
  const c = clearnetFlowResults[flow.id].stats;
  const overheadP50 = Number((m.p50_ms - c.p50_ms).toFixed(1));
  const multiplierP50 = Number((m.p50_ms / Math.max(c.p50_ms, 1)).toFixed(2));
  return {
    id: flow.id,
    label: flow.label,
    network: flow.network,
    chain_id: flow.chain_id,
    rpc_url: flow.url,
    method: flow.payload.method,
    mixnet: m,
    clearnet: c,
    overhead_p50_ms: overheadP50,
    multiplier_p50_x: multiplierP50,
    mixnet_sample_result: mixFlowResults[flow.id].sample_result,
    clearnet_sample_result: clearnetFlowResults[flow.id].sample_result,
  };
});

const proof = {
  schema_version: '1.0.0',
  generated_at_utc: new Date().toISOString(),
  execution_mode: 'LIVE_NYM_MAINNET',
  project: 'MixCloak',
  author: 'LessonF (lesson-f)',
  startup_config: startupConfig,
  tunnel: {
    setup_ms: tunnelSetupMs,
    state: tunnelState.state,
    ...tunnelMeta,
    cold_first_requests: coldFirstRequests,
  },
  source_ip_proof: {
    echo_service_url: mixIp.url,
    mixnet_exit_ip: mixIp.ip,
    mixnet_echo_latency_ms: mixIp.latency_ms,
    clearnet_ip_redacted: clearnetIpRedacted,
    clearnet_ip_sha256_prefix: clearnetIpHashPrefix,
    clearnet_echo_latency_ms: directIpInfo.latency_ms,
    ips_differ: ipsDiffer,
    nym_directory_verification: nymDirectoryMatch,
  },
  bypass_check: {
    node_version: process.versions.node,
    channels_monitored: ['net.client.socket', 'undici:request:create'],
    setup_phase_socket_count: socketEvents.filter((e) => e.phase === 'setup').length,
    setup_phase_hosts: setupUndiciHosts,
    app_phase_socket_count: appSocketEvents.length,
    app_phase_undici_request_count: appUndiciEvents.length,
    app_phase_bypass_count: appBypassSockets.length + appBypassUndici.length,
    app_phase_status: appBypassSockets.length + appBypassUndici.length === 0 ? 'PASS' : 'FAIL',
    negative_tripwire_test: {
      description: 'Simulated direct native fetch() leak to https://bsc-dataseed.bnbchain.org',
      detected: tripwireTriggered,
      captured_host: tripwireCapturedHost,
      undici_channel_hits: leakedRouted.length,
      socket_channel_hits: tripwireSockets.length,
      expected_exit_code_on_leak: 1,
      status: tripwireTriggered ? 'PASS_TRIPWIRE_CAUGHT_LEAK' : 'FAIL_MISSED_LEAK',
    },
  },
  bep20_live_proof: bep20Proof,
  latency_benchmarks: flowComparisons,
};

const outDir = path.resolve(__dirname, '..', 'proofs');
fs.mkdirSync(outDir, { recursive: true });
const outPath = path.join(outDir, 'live_routing_benchmark.json');
fs.writeFileSync(outPath, JSON.stringify(proof, null, 2) + '\n', 'utf8');
origLog(`\n[MixCloak] Saved REAL live Nym benchmark proof to: ${outPath}`);
origLog(
  `[MixCloak] Summary: ips_differ=${ipsDiffer}, nym_dir_verified=${Boolean(nymDirectoryMatch?.ip_exact_match)}, app_bypasses=${proof.bypass_check.app_phase_bypass_count}, tripwire=${proof.bypass_check.negative_tripwire_test.status}`
);

process.exit(proof.bypass_check.app_phase_status === 'PASS' && ipsDiffer && tripwireTriggered ? 0 : 1);
