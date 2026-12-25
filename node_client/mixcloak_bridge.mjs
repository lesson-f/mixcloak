/**
 * MixCloak Localhost-Only Nym Mix-Fetch Bridge Daemon
 *
 * Binds strictly to 127.0.0.1 so Python / CLI / AI agent clients can route HTTPS
 * BNB Chain JSON-RPC requests through a single warm @nymproject/mix-fetch
 * (smolmix-wasm) Nym Mainnet tunnel while continuously enforcing:
 *  - Node.js net.client.socket + undici:request:create bypass detection
 *  - DNS-rebinding Host header guard & browser Origin/Sec-Fetch-Site CSRF rejection
 *  - Optional constant-time Bearer token auth (MIXCLOAK_BRIDGE_TOKEN)
 *  - Destination HTTPS, SSRF private-IP block, host allowlist & redirect='error'
 */
import crypto from 'node:crypto';
import dc from 'node:diagnostics_channel';
import http from 'node:http';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { setupMixTunnel, mixFetch, getTunnelState } from '@nymproject/mix-fetch';
import { assertSafeHttpsDestination } from './bnb_ethers_adapter.mjs';

const PORT = Number(process.env.MIXCLOAK_BRIDGE_PORT || 18490);
const HOST = '127.0.0.1';
const MAX_BODY_BYTES = 1_048_576; // 1 MiB strict request cap

export const ROUTED_HOSTS = new Set([
  'bsc-dataseed.bnbchain.org',
  'bsc-dataseed-public.bnbchain.org',
  'bsc-dataseed.defibit.io',
  'bsc-dataseed.ninicoin.io',
  'bsc-testnet-dataseed.bnbchain.org',
  'bsc-testnet.bnbchain.org',
  'bsc-prebsc-dataseed.bnbchain.org',
  'opbnb-mainnet-rpc.bnbchain.org',
  'opbnb.publicnode.com',
  'opbnb-testnet-rpc.bnbchain.org',
  'opbnb-testnet.publicnode.com',
]);

export const ECHO_CANARY_HOSTS = new Set([
  'api.ipify.org',
  'icanhazip.com',
  'checkip.amazonaws.com',
]);

function buildAllowedTargetHosts(extraCsv = process.env.MIXCLOAK_ALLOWED_HOSTS || '') {
  const allowed = new Set([...ROUTED_HOSTS, ...ECHO_CANARY_HOSTS]);
  for (const item of extraCsv.split(',')) {
    const clean = item.trim().toLowerCase().replace(/\.$/, '');
    if (clean) allowed.add(clean);
  }
  return allowed;
}

export function isRoutedBnbHost(hostname) {
  const norm = String(hostname || '').trim().toLowerCase().replace(/\.$/, '');
  if (!norm) return false;
  return ROUTED_HOSTS.has(norm) || norm === 'bnbchain.org' || norm.endsWith('.bnbchain.org');
}

function timingSafeTokenMatch(expected, provided) {
  const a = Buffer.from(String(expected), 'utf8');
  const b = Buffer.from(String(provided || ''), 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

/**
 * Enforce localhost DNS-rebinding, browser CSRF, and optional Bearer token guards.
 */
export function validateBridgeRequestSecurity(headers, port = PORT, requiredToken = process.env.MIXCLOAK_BRIDGE_TOKEN || '') {
  const hostHdr = String(headers['host'] || '').trim().toLowerCase();
  const allowedHosts = new Set([
    `127.0.0.1:${port}`,
    `localhost:${port}`,
    '127.0.0.1',
    'localhost',
  ]);
  if (!allowedHosts.has(hostHdr)) {
    return { ok: false, status: 403, error: `Blocked invalid Host header '${hostHdr}' (DNS-rebinding guard)` };
  }

  // Block drive-by browser web-page requests (Origin / cross-site Fetch Metadata)
  if (headers['origin']) {
    return { ok: false, status: 403, error: 'Blocked browser Origin request to localhost MixCloak bridge (CSRF guard)' };
  }
  const secFetchSite = String(headers['sec-fetch-site'] || '').trim().toLowerCase();
  if (secFetchSite && secFetchSite !== 'none' && secFetchSite !== 'same-origin') {
    return { ok: false, status: 403, error: `Blocked cross-site browser request (Sec-Fetch-Site=${secFetchSite})` };
  }

  if (requiredToken) {
    const auth = String(headers['authorization'] || '');
    const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : String(headers['x-mixcloak-token'] || '');
    if (!timingSafeTokenMatch(requiredToken, token)) {
      return { ok: false, status: 401, error: 'Unauthorized: missing or invalid MIXCLOAK_BRIDGE_TOKEN' };
    }
  }

  return { ok: true };
}

/**
 * Validate requested target URL against HTTPS requirement, private-IP SSRF, and host allowlist.
 */
export function validateBridgeTargetUrl(targetUrl, allowedHosts = buildAllowedTargetHosts()) {
  let parsed;
  try {
    parsed = assertSafeHttpsDestination(targetUrl);
  } catch (err) {
    const msg = err?.message || String(err);
    const isPlaintext = msg.includes('PlaintextExitError');
    return { ok: false, status: 400, plaintext_blocked: isPlaintext, error: msg };
  }
  const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!allowedHosts.has(host) && !isRoutedBnbHost(host)) {
    return {
      ok: false,
      status: 403,
      error: `Blocked non-allowlisted destination host '${host}' on MixCloak bridge`,
    };
  }
  return { ok: true, url: parsed.toString(), host };
}

export async function startBridgeDaemon() {
  let phase = 'setup';
  let verifiedExitIp = null;
  const bypassHits = [];
  const allowedHosts = buildAllowedTargetHosts();

  dc.subscribe('undici:request:create', ({ request }) => {
    if (phase !== 'app') return;
    try {
      const hostname = new URL(request?.origin || '').hostname;
      if (isRoutedBnbHost(hostname)) {
        bypassHits.push({ ts: new Date().toISOString(), layer: 'undici:request:create', hostname, method: request.method });
        console.error(`[MixCloak][BRIDGE_BYPASS_ALERT] Direct undici request to ${hostname}`);
      }
    } catch {
      // ignore malformed origin
    }
  });

  dc.subscribe('net.client.socket', ({ socket }) => {
    if (phase !== 'app') return;
    let lookedUpHost = '';
    socket.once('lookup', (_err, _addr, _family, name) => {
      lookedUpHost = String(name || '');
      if (isRoutedBnbHost(lookedUpHost)) {
        bypassHits.push({ ts: new Date().toISOString(), layer: 'net.client.socket', hostname: lookedUpHost });
        console.error(`[MixCloak][BRIDGE_BYPASS_ALERT] Direct TCP/DNS socket lookup to ${lookedUpHost}`);
      }
    });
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
      redirect: 'error',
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
    res.setHeader('X-Content-Type-Options', 'nosniff');

    const sec = validateBridgeRequestSecurity(req.headers, PORT);
    if (!sec.ok) {
      res.writeHead(sec.status);
      res.end(JSON.stringify({ ok: false, error: sec.error }));
      return;
    }

    if (req.method === 'GET' && req.url === '/health') {
      const state = await getTunnelState();
      res.writeHead(200);
      res.end(
        JSON.stringify({
          ok: state.state === 'ready' && bypassHits.length === 0,
          state: state.state,
          setup_ms: setupMs,
          exit_ip: verifiedExitIp,
          bypass_hits: bypassHits.length,
        })
      );
      return;
    }

    if (req.method === 'POST' && req.url === '/mixfetch') {
      const ctype = String(req.headers['content-type'] || '').toLowerCase();
      if (!ctype.startsWith('application/json')) {
        res.writeHead(415);
        res.end(JSON.stringify({ ok: false, error: 'Content-Type: application/json is required' }));
        return;
      }

      const chunks = [];
      let totalBytes = 0;
      for await (const chunk of req) {
        totalBytes += chunk.length;
        if (totalBytes > MAX_BODY_BYTES) {
          res.writeHead(413);
          res.end(JSON.stringify({ ok: false, error: 'Request payload exceeds 1 MiB limit' }));
          return;
        }
        chunks.push(chunk);
      }
      const raw = Buffer.concat(chunks).toString('utf8');

      try {
        const payload = JSON.parse(raw);
        const targetCheck = validateBridgeTargetUrl(String(payload.url || ''), allowedHosts);
        if (!targetCheck.ok) {
          res.writeHead(targetCheck.status);
          res.end(
            JSON.stringify({
              ok: false,
              plaintext_blocked: Boolean(targetCheck.plaintext_blocked),
              error: targetCheck.error,
            })
          );
          return;
        }
        const timeoutMs = Math.min(Math.max(Number(payload.timeout_ms || 35_000), 1_000), 120_000);
        const mRes = await mixFetch(targetCheck.url, {
          method: String(payload.method || 'GET').toUpperCase(),
          headers: payload.headers || { Accept: 'application/json' },
          body: payload.body ?? undefined,
          redirect: 'error',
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
  return server;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  await startBridgeDaemon();
}
