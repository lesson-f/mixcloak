/**
 * MixCloak TypeScript/ESM Wallet & ethers v6 / viem / anon-rpc Adapter
 *
 * Shows how any BNB Smart Chain or opBNB JavaScript/TypeScript wallet or dApp
 * plugs MixCloak's fail-closed Nym mixnet transport directly into:
 *  1) ethers v6 `FetchRequest.getUrlFunc = mixGetUrl`
 *  2) viem custom `http(url, { fetchFn: createStrictBnbMixFetch(...) })`
 *  3) Ethereum Foundation `anon-rpc` sandboxed Nym worker specifier
 */
import net from 'node:net';
import { setupMixTunnel, mixFetch, mixGetUrl, getTunnelState } from '@nymproject/mix-fetch';

export const BNB_RPC_ENDPOINTS = {
  bscMainnet: { chainId: 56, url: 'https://bsc-dataseed.bnbchain.org' },
  bscTestnet: { chainId: 97, url: 'https://bsc-testnet-dataseed.bnbchain.org' },
  opBnbMainnet: { chainId: 204, url: 'https://opbnb-mainnet-rpc.bnbchain.org' },
  opBnbTestnet: { chainId: 5611, url: 'https://opbnb-testnet-rpc.bnbchain.org' },
};

/** Official Nym anon-rpc worker specifier pinned on Ethereum mainnet (keccak256 verified) */
export const NYM_ANON_RPC_SPECIFIER = '0x3aCD9742C68F6d993066Ae25533e09b9e1f60eD0';

function isPrivateOrNonGlobalIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // RFC 6598 CGNAT
  if (a === 169 && b === 254) return true; // Link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0 && c === 0) return true;
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true; // Multicast & reserved
  return false;
}

function isPrivateOrNonGlobalIp(rawHost) {
  const host = rawHost.replace(/^\[|\]$/g, '').toLowerCase();
  const v = net.isIP(host);
  if (v === 4) return isPrivateOrNonGlobalIpv4(host);
  if (v === 6) {
    if (host === '::' || host === '::1') return true;
    if (host.startsWith('fe8') || host.startsWith('fe9') || host.startsWith('fea') || host.startsWith('feb')) return true;
    if (host.startsWith('fc') || host.startsWith('fd') || host.startsWith('ff')) return true;
    if (host.startsWith('::ffff:')) {
      const tail = host.slice(7);
      if (net.isIP(tail) === 4) return isPrivateOrNonGlobalIpv4(tail);
      return true;
    }
    return false;
  }
  return false;
}

/**
 * Validate outbound target URL against plaintext http:// exit leaks & SSRF.
 */
export function assertSafeHttpsDestination(urlStr) {
  const parsed = new URL(String(urlStr));
  if (parsed.protocol !== 'https:') {
    throw new Error(`MixCloak PlaintextExitError: refused non-HTTPS RPC target ${urlStr}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`MixCloak BypassGuard: refused embedded credentials in ${urlStr}`);
  }
  const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (
    !host ||
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    isPrivateOrNonGlobalIp(host)
  ) {
    throw new Error(`MixCloak BypassGuard: refused non-public destination ${urlStr}`);
  }
  return parsed;
}

let tunnelInitPromise = null;

/**
 * Memoised one-shot tunnel bring-up (per Nym Browser Routing best practice).
 * Clears promise on failure so callers can recover cleanly instead of hanging.
 */
export function ensureMixCloakTunnel(opts = {}) {
  tunnelInitPromise ??= setupMixTunnel({ forceTls: true, ...opts }).catch((err) => {
    tunnelInitPromise = null;
    throw err;
  });
  return tunnelInitPromise;
}

/**
 * Fail-closed fetch adapter for viem / custom BNB JSON-RPC clients.
 * Refuses plain http:// (exit-node cleartext leak) and refuses clearnet fallback.
 */
export async function strictBnbMixFetch(input, init = {}) {
  const isReq = typeof Request !== 'undefined' && input instanceof Request;
  const urlStr = isReq ? input.url : String(input);
  assertSafeHttpsDestination(urlStr);

  const state = await getTunnelState();
  if (state.state !== 'ready') {
    throw new Error(`MixCloak fail-closed: Nym tunnel state is '${state.state}', refusing clearnet fallback`);
  }

  const headers = new Headers(isReq ? input.headers : undefined);
  if (init.headers) {
    new Headers(init.headers).forEach((v, k) => headers.set(k, v));
  }
  if (!headers.has('Accept')) headers.set('Accept', 'application/json');

  const mergedInit = {
    method: init.method ?? (isReq ? input.method : 'GET'),
    ...init,
    headers,
    redirect: 'error',
  };
  if (mergedInit.body === undefined && isReq && input.body !== null) {
    mergedInit.body = await input.clone().text();
  }
  return mixFetch(urlStr, mergedInit);
}

/**
 * Drop-in ethers v6 getUrlFunc wrapper enforcing HTTPS, public host & tunnel-ready state.
 */
export async function strictEthersGetUrl(req, cancel) {
  assertSafeHttpsDestination(req?.url || '');
  const state = await getTunnelState();
  if (state.state !== 'ready') {
    throw new Error(`MixCloak fail-closed: Nym tunnel state is '${state.state}'`);
  }
  return mixGetUrl(req, cancel);
}
