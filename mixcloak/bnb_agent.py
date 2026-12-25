"""BNBPrivacyAgent — Privacy-preserving BNB Smart Chain & opBNB RPC Wallet and Agent.

Routes 100% of BNB Chain JSON-RPC reads (chainId, blockNumber, gasPrice, getBalance,
BEP-20 eth_call, estimateGas, getTransactionCount) and signed raw transaction broadcasts
(eth_sendRawTransaction) strictly through Nym mixnet via StrictMixnetTransport.
Private keys NEVER leave the local process; EIP-155 signing runs completely offline.
"""

from __future__ import annotations

import itertools
from decimal import Decimal
from typing import Any, Dict, Optional

from mixcloak.bypass_guard import MixCloakError
from mixcloak.config import BEP20_TOKENS, NETWORKS, NetworkSpec
from mixcloak.crypto_eip155 import BEP20ABI, EIP155Signer, SignedTransaction, to_checksum_address
from mixcloak.transport import StrictMixnetTransport


class BNBJsonRpcError(MixCloakError):
    """Raised when a BNB Chain JSON-RPC node returns a structured RPC error."""


class BNBPrivacyAgent:
    """Shielded BNB Smart Chain / opBNB Agent & Wallet over Nym Mixnet."""

    def __init__(
        self,
        transport: StrictMixnetTransport,
        network: str = "bsc_mainnet",
        rpc_url: Optional[str] = None,
        signer: Optional[EIP155Signer] = None,
    ) -> None:
        if network not in NETWORKS:
            raise ValueError(f"Unknown BNB network {network!r}. Choose from: {list(NETWORKS)}")
        self.transport = transport
        self.network: NetworkSpec = NETWORKS[network]
        self.rpc_url = rpc_url or self.network.rpc_urls[0]
        self.signer = signer
        self._req_id = itertools.count(1)

    def rpc(self, method: str, params: Optional[list[Any]] = None) -> Any:
        """Send a single JSON-RPC 2.0 request strictly through Nym mixnet."""
        payload = {
            "jsonrpc": "2.0",
            "id": next(self._req_id),
            "method": method,
            "params": params if params is not None else [],
        }
        resp = self.transport.post_json(self.rpc_url, payload)
        if resp.status_code != 200:
            raise BNBJsonRpcError(
                f"RPC HTTP {resp.status_code} from {self.rpc_url}: {resp.text[:240]}"
            )
        body = resp.json()
        if "error" in body and body["error"] is not None:
            raise BNBJsonRpcError(f"RPC error for {method}: {body['error']}")
        if "result" not in body:
            raise BNBJsonRpcError(f"Malformed JSON-RPC response for {method}: {body}")
        return body["result"]

    def get_chain_id(self, verify_expected: bool = True) -> int:
        chain_id = int(self.rpc("eth_chainId", []), 16)
        if verify_expected and chain_id != self.network.chain_id:
            raise BNBJsonRpcError(
                f"Chain ID mismatch on {self.rpc_url}: expected {self.network.chain_id}, got {chain_id}"
            )
        return chain_id

    def get_block_number(self) -> int:
        return int(self.rpc("eth_blockNumber", []), 16)

    def get_gas_price(self) -> int:
        return int(self.rpc("eth_gasPrice", []), 16)

    def get_balance(self, address: str, block: str = "latest") -> Dict[str, Any]:
        checksum = to_checksum_address(address)
        wei = int(self.rpc("eth_getBalance", [checksum, block]), 16)
        bnb = Decimal(wei) / Decimal(10**18)
        return {
            "network": self.network.name,
            "chain_id": self.network.chain_id,
            "address": checksum,
            "balance_wei": wei,
            "balance_bnb": f"{bnb:.8f}",
            "symbol": self.network.currency_symbol,
            "routed_via": "nym-mixnet",
        }

    def get_nonce(self, address: str, block: str = "pending") -> int:
        checksum = to_checksum_address(address)
        return int(self.rpc("eth_getTransactionCount", [checksum, block]), 16)

    def eth_call(self, to: str, data_hex: str, block: str = "latest") -> str:
        checksum_to = to_checksum_address(to)
        return str(self.rpc("eth_call", [{"to": checksum_to, "data": data_hex}, block]))

    def estimate_gas(
        self,
        *,
        to: str,
        from_address: Optional[str] = None,
        value_wei: int = 0,
        data_hex: str = "0x",
    ) -> int:
        tx_obj: Dict[str, str] = {
            "to": to_checksum_address(to),
            "value": hex(value_wei),
            "data": data_hex,
        }
        if from_address:
            tx_obj["from"] = to_checksum_address(from_address)
        return int(self.rpc("eth_estimateGas", [tx_obj]), 16)

    def read_bep20(
        self,
        token: str,
        holder: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Query BEP-20 token metadata and optional holder balance strictly via Nym mixnet."""
        token_map = BEP20_TOKENS.get(self.network.key, {})
        token_addr = to_checksum_address(token_map.get(token.upper(), token))

        sym_hex = self.eth_call(token_addr, BEP20ABI.encode_symbol())
        dec_hex = self.eth_call(token_addr, BEP20ABI.encode_decimals())
        sup_hex = self.eth_call(token_addr, BEP20ABI.encode_total_supply())

        symbol = BEP20ABI.decode_string(sym_hex)
        decimals = BEP20ABI.decode_uint256(dec_hex)
        total_supply_raw = BEP20ABI.decode_uint256(sup_hex)
        scale = Decimal(10) ** decimals

        out: Dict[str, Any] = {
            "network": self.network.name,
            "chain_id": self.network.chain_id,
            "token_address": token_addr,
            "symbol": symbol,
            "decimals": decimals,
            "total_supply_raw": total_supply_raw,
            "total_supply_formatted": f"{Decimal(total_supply_raw) / scale:,.4f}",
            "routed_via": "nym-mixnet",
        }

        if holder:
            holder_cs = to_checksum_address(holder)
            bal_hex = self.eth_call(token_addr, BEP20ABI.encode_balance_of(holder_cs))
            bal_raw = BEP20ABI.decode_uint256(bal_hex)
            out["holder"] = holder_cs
            out["holder_balance_raw"] = bal_raw
            out["holder_balance_formatted"] = f"{Decimal(bal_raw) / scale:,.6f}"
        return out

    def build_and_sign_transfer(
        self,
        *,
        to: str,
        value_wei: int,
        gas_limit: int = 21_000,
        gas_price: Optional[int] = None,
        nonce: Optional[int] = None,
        data: str = "0x",
    ) -> SignedTransaction:
        """Sign a native BNB transfer locally via EIP-155 (fetches missing nonce/gas via Nym)."""
        if self.signer is None:
            raise MixCloakError("No local EIP155Signer configured on BNBPrivacyAgent.")
        resolved_nonce = nonce if nonce is not None else self.get_nonce(self.signer.address)
        resolved_gas_price = gas_price if gas_price is not None else self.get_gas_price()
        return self.signer.sign_transaction(
            nonce=resolved_nonce,
            gas_price=resolved_gas_price,
            gas_limit=gas_limit,
            to=to,
            value_wei=value_wei,
            data=data,
            chain_id=self.network.chain_id,
        )

    def build_and_sign_bep20_transfer(
        self,
        *,
        token_address: str,
        recipient: str,
        amount_raw: int,
        gas_limit: int = 65_000,
        gas_price: Optional[int] = None,
        nonce: Optional[int] = None,
    ) -> SignedTransaction:
        """Encode BEP-20 transfer calldata and sign EIP-155 locally offline."""
        calldata = BEP20ABI.encode_transfer(recipient, amount_raw)
        return self.build_and_sign_transfer(
            to=token_address,
            value_wei=0,
            gas_limit=gas_limit,
            gas_price=gas_price,
            nonce=nonce,
            data=calldata,
        )

    def broadcast_raw_transaction(self, raw_tx_hex: str) -> str:
        """Broadcast a locally signed raw tx strictly through Nym mixnet."""
        if not raw_tx_hex.startswith("0x") or len(raw_tx_hex) < 20:
            raise ValueError(f"Invalid signed raw transaction hex: {raw_tx_hex[:24]!r}")
        return str(self.rpc("eth_sendRawTransaction", [raw_tx_hex]))

    def get_privacy_audit(self) -> Dict[str, Any]:
        return {
            "network": self.network.name,
            "chain_id": self.network.chain_id,
            "rpc_url": self.rpc_url,
            "startup_config": self.transport.config.to_audit_dict(),
            "bypass_guard": self.transport.bypass_guard.audit_report(),
            "routed_calls_count": len(self.transport.audit_log),
            "audit_log": list(self.transport.audit_log),
        }
