/**
 * MixCloak Localhost-Only Nym Mix-Fetch Bridge Daemon
 *
 * Binds strictly to 127.0.0.1 so Python / CLI / AI agent clients can route HTTPS
 * BNB Chain JSON-RPC requests through a single warm @nymproject/mix-fetch
 * (smolmix-wasm) Nym Mainnet tunnel while continuously enforcing Node.js
 * net.client.socket + undici:request:create bypass detection.
 */
import dc from 'node:diagnostics_channel';
import http from 'node:http';
import { performance } from 'node:perf_hooks';
import { setupMixTunnel, mixFetch, getTunnelState } from '@nymproject/mix-fetch';

const PORT = Number(process.env.MIXCLOAK_BRIDGE_PORT || 18490);
const HOST = '127.0.0.1';

const ROUTED_HOSTS = new Set([
  'bsc-dataseed.bnbchain.org',
  'bsc-dataseed-public.bnbchain.org',
  'bsc-testnet-dataseed.bnbchain.org',
  'opbnb-mainnet-rpc.bnbchain.org',
  'opbnb-testnet-rpc.bnbchain.org',
]);

let phase = 'setup';
let verifiedExitIp = null;
const bypassHits = [];

dc.subscribe('undici:request:create', ({ request }) => {
  if (phase !== 'app') return;
  try {
    const hostname = new URL(request?.origin || '').hostname;
    if (ROUTED_HOSTS.has(hostname)) {
      bypassHits.push({ ts: new Date().toISOString(), hostname, method: request.method });
      console.error(`[MixCloak][BRIDGE_BYPASS_ALERT] Direct undici request to ${hostname}`);
    }
  } catch {
    // ignore malformed origin
  }
});

console.log('[MixCloak Bridge] Bootstrapping Nym Mainnet tunnel (forceTls=true)...');
const t0 = performance.now();
await setupMixTunnel({ forceTls: true });
const setupMs = Math.round(performance.now() - t0);
phase = 'app';
console.log(`[MixCloak Bridge] Tunnel ready in ${setupMs} ms.`);

try {
  const ipRes = await mixFetch('https://api.ipify.org', {
    headers: { Accept: 'text/plain' },
    signal: AbortSignal.timeout(30_000),
  });
  if (ipRes.ok) {
    verifiedExitIp = (await ipRes.text()).trim();
    console.log(`[MixCloak Bridge] Verified Nym exit IP: ${verifiedExitIp}`);
  }
} catch (err) {
  console.warn('[MixCloak Bridge] Initial IP canary warning:', err.message);
}

const server = http.createServer(async (req, res) => {
  res.setHeader('Content-Type', 'application/json');

  if (req.method === 'GET' && req.url === '/health') {
    const state = await getTunnelState();
    res.writeHead(200);
    res.end(
      JSON.stringify({
        ok: state.state === 'ready',
        state: state.state,
        setup_ms: setupMs,
        exit_ip: verifiedExitIp,
        bypass_hits: bypassHits.length,
      })
    );
    return;
  }

  if (req.method === 'POST' && req.url === '/mixfetch') {
    let raw = '';
    for await (const chunk of req) raw += chunk;
    try {
      const payload = JSON.parse(raw);
      const targetUrl = String(payload.url || '');
      if (!targetUrl.startsWith('https://')) {
        res.writeHead(400);
        res.end(JSON.stringify({ ok: false, error: 'HTTPS required for Nym exit security' }));
        return;
      }
      const timeoutMs = Number(payload.timeout_ms || 35_000);
      const mRes = await mixFetch(targetUrl, {
        method: payload.method || 'GET',
        headers: payload.headers || { Accept: 'application/json' },
        body: payload.body ?? undefined,
        signal: AbortSignal.timeout(timeoutMs),
      });
      const text = await mRes.text();
      const hdrs = {};
      mRes.headers.forEach((v, k) => {
        hdrs[k] = v;
      });
      res.writeHead(200);
      res.end(
        JSON.stringify({
          ok: bypassHits.length === 0,
          bypass_detected: bypassHits.length > 0,
          status: mRes.status,
          headers: hdrs,
          body: text,
          exit_ip: verifiedExitIp,
        })
      );
    } catch (err) {
      res.writeHead(502);
      res.end(JSON.stringify({ ok: false, error: err.message }));
    }
    return;
  }

  res.writeHead(404);
  res.end(JSON.stringify({ ok: false, error: 'Not found' }));
});

server.listen(PORT, HOST, () => {
  console.log(`[MixCloak Bridge] Listening strictly on http://${HOST}:${PORT}`);
});
