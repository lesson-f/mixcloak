/**
 * MixCloak TypeScript/ESM Wallet & ethers v6 / viem / anon-rpc Adapter
 *
 * Shows how any BNB Smart Chain or opBNB JavaScript/TypeScript wallet or dApp
 * plugs MixCloak's fail-closed Nym mixnet transport directly into:
 *  1) ethers v6 `FetchRequest.getUrlFunc = mixGetUrl`
 *  2) viem custom `http(url, { fetchFn: createStrictBnbMixFetch(...) })`
 *  3) Ethereum Foundation `anon-rpc` sandboxed Nym worker specifier
 */
import { setupMixTunnel, mixFetch, mixGetUrl, getTunnelState } from '@nymproject/mix-fetch';

export const BNB_RPC_ENDPOINTS = {
  bscMainnet: { chainId: 56, url: 'https://bsc-dataseed.bnbchain.org' },
  bscTestnet: { chainId: 97, url: 'https://bsc-testnet-dataseed.bnbchain.org' },
  opBnbMainnet: { chainId: 204, url: 'https://opbnb-mainnet-rpc.bnbchain.org' },
  opBnbTestnet: { chainId: 5611, url: 'https://opbnb-testnet-rpc.bnbchain.org' },
};

/** Official Nym anon-rpc worker specifier pinned on Ethereum mainnet (keccak256 verified) */
export const NYM_ANON_RPC_SPECIFIER = '0x3aCD9742C68F6d993066Ae25533e09b9e1f60eD0';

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
  const urlStr = input instanceof Request ? input.url : String(input);
  const parsed = new URL(urlStr);
  if (parsed.protocol !== 'https:') {
    throw new Error(`MixCloak PlaintextExitError: refused non-HTTPS RPC target ${urlStr}`);
  }
  const state = await getTunnelState();
  if (state.state !== 'ready') {
    throw new Error(`MixCloak fail-closed: Nym tunnel state is '${state.state}', refusing clearnet fallback`);
  }
  const headers = new Headers(init.headers || {});
  if (!headers.has('Accept')) headers.set('Accept', 'application/json');
  return mixFetch(urlStr, { ...init, headers });
}

/**
 * Drop-in ethers v6 getUrlFunc wrapper enforcing HTTPS & tunnel-ready state.
 */
export async function strictEthersGetUrl(req, cancel) {
  if (!req.url.startsWith('https://')) {
    throw new Error(`MixCloak PlaintextExitError: refused non-HTTPS ethers RPC ${req.url}`);
  }
  const state = await getTunnelState();
  if (state.state !== 'ready') {
    throw new Error(`MixCloak fail-closed: Nym tunnel state is '${state.state}'`);
  }
  return mixGetUrl(req, cancel);
}
