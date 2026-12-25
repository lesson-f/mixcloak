"""Pure-Python Ethereum / BNB Smart Chain cryptography: Keccak-256, secp256k1,
RFC 6979 deterministic ECDSA, RLP encoding, EIP-155 signing, and BEP-20 ABI helpers.

Zero C-extension or web3 wheel dependencies so MixCloak works deterministically across
any Python 3.10+ environment and signs all BSC/opBNB transactions 100% locally offline
before broadcasting raw transaction bytes strictly through the Nym mixnet.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Any, List, Sequence, Tuple, Union

# ---------------------------------------------------------------------------
# 1. Keccak-256 (Ethereum / BSC pre-NIST 0x01 padding)
# ---------------------------------------------------------------------------

_MASK64 = (1 << 64) - 1

_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


def _rotl64(val: int, shift: int) -> int:
    return ((val << shift) | (val >> (64 - shift))) & _MASK64


def _keccak_f1600(state: List[int]) -> None:
    for rc in _RC:
        # Theta
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        # Rho + Pi
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(state[x + 5 * y], _ROT[x][y])
        # Chi
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ ((~b[((x + 1) % 5) + 5 * y] & _MASK64) & b[((x + 2) % 5) + 5 * y])
        # Iota
        state[0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Compute Ethereum/BNB-compatible Keccak-256 hash (rate=136 bytes, 0x01 pad)."""
    rate = 136
    state = [0] * 25
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80

    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[i * 8 : (i + 1) * 8], "little")
            state[i] ^= lane
        _keccak_f1600(state)

    out = bytearray()
    for i in range(4):
        out.extend(state[i].to_bytes(8, "little"))
    return bytes(out)


# ---------------------------------------------------------------------------
# 2. secp256k1 Curve & RFC 6979 Deterministic ECDSA (with EIP-2 low-s)
# ---------------------------------------------------------------------------

_SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_SECP_G = (_SECP_GX, _SECP_GY)

Point = Union[Tuple[int, int], None]


def _point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _SECP_P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, -1, _SECP_P)) % _SECP_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, _SECP_P)) % _SECP_P
    x3 = (lam * lam - x1 - x2) % _SECP_P
    y3 = (lam * (x1 - x3) - y1) % _SECP_P
    return (x3, y3)


def _point_mul(k: int, p: Point = _SECP_G) -> Point:
    k = k % _SECP_N
    result: Point = None
    addend: Point = p
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def _rfc6979_k(privkey_int: int, msg_hash: bytes) -> int:
    """RFC 6979 deterministic nonce generation with HMAC-SHA256."""
    x = privkey_int.to_bytes(32, "big")
    h1 = (int.from_bytes(msg_hash, "big") % _SECP_N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < _SECP_N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def _strip_hex_prefix(val: str) -> str:
    s = val.strip()
    if s.startswith(("0x", "0X")):
        return s[2:]
    return s


def _parse_privkey(privkey: Union[str, bytes]) -> int:
    raw = bytes.fromhex(_strip_hex_prefix(privkey)) if isinstance(privkey, str) else privkey
    if len(raw) != 32:
        raise ValueError("Private key must be exactly 32 bytes.")
    val = int.from_bytes(raw, "big")
    if not (1 <= val < _SECP_N):
        raise ValueError("Private key out of secp256k1 scalar range.")
    return val


def to_checksum_address(address: str) -> str:
    """Encode an EVM/BNB 20-byte address using EIP-55 mixed-case checksum."""
    clean = _strip_hex_prefix(address).lower()
    if len(clean) != 40:
        raise ValueError(f"Invalid 20-byte address: {address!r}")
    int(clean, 16)  # validate hex
    hashed = keccak256(clean.encode("ascii")).hex()
    out = ["0x"]
    for ch, hch in zip(clean, hashed):
        out.append(ch.upper() if ch in "abcdef" and int(hch, 16) >= 8 else ch)
    return "".join(out)


def private_key_to_address(privkey: Union[str, bytes]) -> str:
    """Derive EIP-55 checksummed BNB/Ethereum address from 32-byte private key."""
    d = _parse_privkey(privkey)
    pub = _point_mul(d, _SECP_G)
    assert pub is not None
    pub_bytes = pub[0].to_bytes(32, "big") + pub[1].to_bytes(32, "big")
    addr_hex = keccak256(pub_bytes)[-20:].hex()
    return to_checksum_address("0x" + addr_hex)


def ecdsa_sign_recoverable(msg_hash: bytes, privkey: Union[str, bytes]) -> Tuple[int, int, int]:
    """Return canonical (recid in {0, 1}, r, s) with EIP-2 low-s."""
    if len(msg_hash) != 32:
        raise ValueError("msg_hash must be 32 bytes")
    d = _parse_privkey(privkey)
    z = int.from_bytes(msg_hash, "big")
    k = _rfc6979_k(d, msg_hash)
    pt = _point_mul(k, _SECP_G)
    assert pt is not None
    x1, y1 = pt
    r = x1 % _SECP_N
    if r == 0:
        raise RuntimeError("Degenerate ECDSA r=0")
    s = (pow(k, -1, _SECP_N) * (z + r * d)) % _SECP_N
    if s == 0:
        raise RuntimeError("Degenerate ECDSA s=0")
    # EIP-155 / EIP-2 y-parity is strictly 1 bit in {0, 1} so v = chainId * 2 + 35 + yParity never corrupts chainId
    recid = y1 & 1
    if s > _SECP_N // 2:
        s = _SECP_N - s
        recid ^= 1
    return recid, r, s


# ---------------------------------------------------------------------------
# 3. RLP Encoding & EIP-155 Legacy Transaction Signing (BSC / opBNB)
# ---------------------------------------------------------------------------

def _int_to_min_bytes(val: int) -> bytes:
    if val < 0:
        raise ValueError("RLP integers must be non-negative")
    if val == 0:
        return b""
    return val.to_bytes((val.bit_length() + 7) // 8, "big")


def _encode_length(length: int, offset: int) -> bytes:
    if length < 56:
        return bytes([length + offset])
    blen = _int_to_min_bytes(length)
    return bytes([len(blen) + offset + 55]) + blen


def rlp_encode(item: Any) -> bytes:
    """Canonical Ethereum RLP encoder for bytes, ints, and nested sequences."""
    if isinstance(item, int):
        item = _int_to_min_bytes(item)
    if isinstance(item, (bytes, bytearray)):
        b = bytes(item)
        if len(b) == 1 and b[0] < 0x80:
            return b
        return _encode_length(len(b), 0x80) + b
    if isinstance(item, (list, tuple)):
        payload = b"".join(rlp_encode(elem) for elem in item)
        return _encode_length(len(payload), 0xC0) + payload
    raise TypeError(f"Unsupported RLP type: {type(item).__name__}")


@dataclass(frozen=True)
class SignedTransaction:
    """Locally signed EIP-155 BNB Chain transaction ready for private mixnet broadcast."""

    sender: str
    to: str
    chain_id: int
    nonce: int
    gas_price: int
    gas_limit: int
    value_wei: int
    data_hex: str
    v: int
    r: int
    s: int
    raw_tx_hex: str
    tx_hash_hex: str


class EIP155Signer:
    """Offline local EIP-155 transaction signer (private key never touches network)."""

    def __init__(self, private_key: Union[str, bytes]) -> None:
        self._privkey_int = _parse_privkey(private_key)
        self._privkey_bytes = self._privkey_int.to_bytes(32, "big")
        self.address = private_key_to_address(self._privkey_bytes)

    def sign_transaction(
        self,
        *,
        nonce: int,
        gas_price: int,
        gas_limit: int,
        to: str,
        value_wei: int,
        data: Union[str, bytes] = b"",
        chain_id: int = 56,
    ) -> SignedTransaction:
        if chain_id < 1:
            raise ValueError(f"EIP-155 chain_id must be >= 1, got {chain_id}")
        if nonce < 0 or gas_price < 0 or value_wei < 0:
            raise ValueError("Transaction nonce, gas_price, and value_wei must be non-negative")
        if gas_limit < 1:
            raise ValueError(f"Transaction gas_limit must be >= 1, got {gas_limit}")

        to_clean = _strip_hex_prefix(to) if to else ""
        to_bytes = bytes.fromhex(to_clean) if to_clean else b""
        if to and len(to_bytes) != 20:
            raise ValueError(f"Invalid recipient address: {to!r}")
        data_bytes = (
            bytes.fromhex(_strip_hex_prefix(data))
            if isinstance(data, str)
            else bytes(data)
        )

        # EIP-155 signing preimage: [nonce, gasPrice, gasLimit, to, value, data, chainId, 0, 0]
        unsigned_rlp = rlp_encode(
            [nonce, gas_price, gas_limit, to_bytes, value_wei, data_bytes, chain_id, 0, 0]
        )
        sighash = keccak256(unsigned_rlp)
        recid, r, s = ecdsa_sign_recoverable(sighash, self._privkey_bytes)
        v = chain_id * 2 + 35 + recid

        signed_rlp = rlp_encode(
            [nonce, gas_price, gas_limit, to_bytes, value_wei, data_bytes, v, r, s]
        )
        tx_hash = keccak256(signed_rlp)

        return SignedTransaction(
            sender=self.address,
            to=to_checksum_address(to) if to else "",
            chain_id=chain_id,
            nonce=nonce,
            gas_price=gas_price,
            gas_limit=gas_limit,
            value_wei=value_wei,
            data_hex="0x" + data_bytes.hex(),
            v=v,
            r=r,
            s=s,
            raw_tx_hex="0x" + signed_rlp.hex(),
            tx_hash_hex="0x" + tx_hash.hex(),
        )


# ---------------------------------------------------------------------------
# 4. BEP-20 ABI Encoding & Decoding Helpers
# ---------------------------------------------------------------------------

class BEP20ABI:
    """Standard BEP-20 / ERC-20 function selector encoding & output decoding."""

    SEL_NAME = "0x06fdde03"          # name()
    SEL_SYMBOL = "0x95d89b41"        # symbol()
    SEL_DECIMALS = "0x313ce567"      # decimals()
    SEL_TOTAL_SUPPLY = "0x18160ddd"  # totalSupply()
    SEL_BALANCE_OF = "0x70a08231"    # balanceOf(address)
    SEL_TRANSFER = "0xa9059cbb"      # transfer(address,uint256)
    SEL_APPROVE = "0x095ea7b3"       # approve(address,uint256)

    @staticmethod
    def selector(signature: str) -> str:
        return "0x" + keccak256(signature.encode("ascii"))[:4].hex()

    @staticmethod
    def _pad_address(addr: str) -> str:
        clean = _strip_hex_prefix(addr).lower()
        if len(clean) != 40:
            raise ValueError(f"Invalid EVM address: {addr!r}")
        int(clean, 16)
        return clean.rjust(64, "0")

    @staticmethod
    def _pad_uint256(val: int) -> str:
        if val < 0 or val >= (1 << 256):
            raise ValueError(f"uint256 out of bounds: {val}")
        return f"{val:064x}"

    @classmethod
    def encode_symbol(cls) -> str:
        return cls.SEL_SYMBOL

    @classmethod
    def encode_decimals(cls) -> str:
        return cls.SEL_DECIMALS

    @classmethod
    def encode_total_supply(cls) -> str:
        return cls.SEL_TOTAL_SUPPLY

    @classmethod
    def encode_balance_of(cls, holder: str) -> str:
        return cls.SEL_BALANCE_OF + cls._pad_address(holder)

    @classmethod
    def encode_transfer(cls, recipient: str, amount_raw: int) -> str:
        return cls.SEL_TRANSFER + cls._pad_address(recipient) + cls._pad_uint256(amount_raw)

    @classmethod
    def encode_approve(cls, spender: str, amount_raw: int) -> str:
        return cls.SEL_APPROVE + cls._pad_address(spender) + cls._pad_uint256(amount_raw)

    @staticmethod
    def decode_uint256(hex_data: str) -> int:
        clean = _strip_hex_prefix(hex_data)
        if not clean:
            return 0
        val = int(clean, 16)
        if val < 0 or val >= (1 << 256):
            raise ValueError(f"Decoded uint256 exceeds 256 bits: {hex_data!r}")
        return val

    @staticmethod
    def decode_string(hex_data: str) -> str:
        clean = _strip_hex_prefix(hex_data)
        if len(clean) % 2 != 0:
            raise ValueError(f"Malformed odd-length ABI hex string: {hex_data!r}")
        if len(clean) == 64:
            # Handle legacy bytes32 string tokens (e.g. MKR-style)
            return bytes.fromhex(clean).rstrip(b"\x00").decode("utf-8", errors="replace")
        if len(clean) < 128:
            raise ValueError(f"ABI string response too short: {hex_data!r}")
        offset_bytes = int(clean[0:64], 16)
        offset = offset_bytes * 2
        if offset + 64 > len(clean):
            raise ValueError(f"ABI string offset out of bounds ({offset_bytes} bytes): {hex_data[:80]!r}")
        length = int(clean[offset : offset + 64], 16)
        end_idx = offset + 64 + length * 2
        if end_idx > len(clean):
            raise ValueError(f"ABI string payload truncated (expected {length} bytes): {hex_data[:80]!r}")
        raw_bytes = bytes.fromhex(clean[offset + 64 : end_idx])
        return raw_bytes.decode("utf-8", errors="replace")
