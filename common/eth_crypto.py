"""
Ethereum Keccak-256, secp256k1 ECDSA signing/recovery, EIP-155 RLP tx codec,
Solidity ABI encoding/decoding, and Merkle root/proof helpers.

Note: Implemented in dependency-free Python so all cryptographic checks
(signing, ecrecover, Keccak-256 digest matching, calldata validation) execute
deterministically even in minimal host environments without web3/eth-account.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Any, Dict, List, Tuple

# ---------------------------------------------------------------------------
# Keccak-256 (original Keccak padding 0x01, used by Ethereum)
# ---------------------------------------------------------------------------

_MASK64 = (1 << 64) - 1

_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

_KECCAK_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


def _rotl64(x: int, n: int) -> int:
    if n == 0:
        return x
    return ((x << n) | (x >> (64 - n))) & _MASK64


def _keccak_f1600(state: List[int]) -> List[int]:
    a = [[state[x + 5 * y] for y in range(5)] for x in range(5)]
    for rc in _KECCAK_RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rotl64(a[x][y], _KECCAK_ROT[x][y])
        for x in range(5):
            for y in range(5):
                a[x][y] = b[x][y] ^ (((~b[(x + 1) % 5][y]) & _MASK64) & b[(x + 2) % 5][y])
        a[0][0] ^= rc
    return [a[x][y] for y in range(5) for x in range(5)]


def keccak256(data: bytes) -> bytes:
    rate = 136
    state = [0] * 25
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] ^= 0x80
    for offset in range(0, len(padded), rate):
        for j in range(rate // 8):
            word = int.from_bytes(padded[offset + 8 * j : offset + 8 * (j + 1)], "little")
            state[j] ^= word
        state = _keccak_f1600(state)
    return b"".join(state[j].to_bytes(8, "little") for j in range(4))


# ---------------------------------------------------------------------------
# secp256k1 Elliptic Curve Operations + RFC 6979 Deterministic ECDSA + ecrecover
# ---------------------------------------------------------------------------

SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
SECP256K1_G = (SECP256K1_GX, SECP256K1_GY)


def _ec_add(p: Tuple[int, int] | None, q: Tuple[int, int] | None) -> Tuple[int, int] | None:
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2:
        if (y1 + y2) % SECP256K1_P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, SECP256K1_P - 2, SECP256K1_P)) % SECP256K1_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % SECP256K1_P, SECP256K1_P - 2, SECP256K1_P)) % SECP256K1_P
    x3 = (lam * lam - x1 - x2) % SECP256K1_P
    y3 = (lam * (x1 - x3) - y1) % SECP256K1_P
    return (x3, y3)


def ec_mul(k: int, p: Tuple[int, int] = SECP256K1_G) -> Tuple[int, int] | None:
    if k <= 0:
        raise ValueError("Scalar must be positive")
    res = None
    cur: Tuple[int, int] | None = p
    while k:
        if k & 1:
            res = _ec_add(res, cur)
        cur = _ec_add(cur, cur)
        k >>= 1
    return res


def privkey_to_address(privkey_bytes: bytes) -> str:
    if len(privkey_bytes) != 32:
        raise ValueError("Private key must be 32 bytes")
    sk = int.from_bytes(privkey_bytes, "big")
    if not (1 <= sk < SECP256K1_N):
        raise ValueError("Private key out of curve range")
    pt = ec_mul(sk)
    assert pt is not None
    pub = pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")
    addr = keccak256(pub)[12:]
    return to_checksum_address(addr.hex())


def to_checksum_address(addr_hex: str) -> str:
    clean = addr_hex.lower().replace("0x", "")
    if len(clean) != 40:
        raise ValueError(f"Invalid address length: {len(clean)}")
    h = keccak256(clean.encode("ascii")).hex()
    return "0x" + "".join(c.upper() if int(h[i], 16) >= 8 else c for i, c in enumerate(clean))


def _rfc6979_k(privkey: int, digest32: bytes) -> int:
    x = privkey.to_bytes(32, "big")
    h1 = digest32
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < SECP256K1_N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def ecdsa_sign_recoverable(privkey_bytes: bytes, digest32: bytes) -> Tuple[int, int, int]:
    """Returns (r, s, recid) using RFC 6979 and EIP-2 low-S normalization."""
    sk = int.from_bytes(privkey_bytes, "big")
    z = int.from_bytes(digest32, "big") % SECP256K1_N
    k = _rfc6979_k(sk, digest32)
    pt = ec_mul(k)
    assert pt is not None
    rx, ry = pt
    r = rx % SECP256K1_N
    if r == 0:
        raise RuntimeError("Zero r encountered")
    s = (pow(k, SECP256K1_N - 2, SECP256K1_N) * (z + r * sk)) % SECP256K1_N
    if s == 0:
        raise RuntimeError("Zero s encountered")
    recid = (ry & 1) | (2 if rx >= SECP256K1_N else 0)
    if s > SECP256K1_N // 2:
        s = SECP256K1_N - s
        recid ^= 1
    return r, s, recid


def ecrecover_address(digest32: bytes, r: int, s: int, recid: int) -> str:
    """Recovers EIP-55 Ethereum address from a secp256k1 signature."""
    if not (1 <= r < SECP256K1_N and 1 <= s < SECP256K1_N):
        raise ValueError("Signature scalars out of curve order")
    if recid not in (0, 1, 2, 3):
        raise ValueError(f"Invalid recovery ID: {recid}")

    x = r + (SECP256K1_N if (recid & 2) else 0)
    if x >= SECP256K1_P:
        raise ValueError("Recovered x >= P")

    alpha = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
    beta = pow(alpha, (SECP256K1_P + 1) // 4, SECP256K1_P)
    if (beta * beta) % SECP256K1_P != alpha:
        raise ValueError("Point is not on secp256k1 curve")
    y = beta if ((beta & 1) == (recid & 1)) else (SECP256K1_P - beta)

    r_pt = (x, y)
    r_inv = pow(r, SECP256K1_N - 2, SECP256K1_N)
    z = int.from_bytes(digest32, "big") % SECP256K1_N
    u1 = (-z * r_inv) % SECP256K1_N
    u2 = (s * r_inv) % SECP256K1_N

    q1 = ec_mul(u1) if u1 != 0 else None
    q2 = ec_mul(u2, r_pt)
    q = _ec_add(q1, q2)
    if q is None:
        raise ValueError("Recovered point at infinity")

    pub = q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big")
    addr = keccak256(pub)[12:]
    return to_checksum_address(addr.hex())


# ---------------------------------------------------------------------------
# Recursive Length Prefix (RLP) Codec & Ethereum EIP-155 Legacy Transactions
# ---------------------------------------------------------------------------

def int_to_big_endian(n: int) -> bytes:
    if n < 0:
        raise ValueError("Negative integer not allowed in RLP")
    if n == 0:
        return b""
    length = (n.bit_length() + 7) // 8
    return n.to_bytes(length, "big")


def rlp_encode(item: Any) -> bytes:
    if isinstance(item, int):
        item = int_to_big_endian(item)
    if isinstance(item, (bytes, bytearray)):
        b = bytes(item)
        if len(b) == 1 and b[0] < 0x80:
            return b
        if len(b) < 56:
            return bytes([0x80 + len(b)]) + b
        len_bytes = int_to_big_endian(len(b))
        return bytes([0xB7 + len(len_bytes)]) + len_bytes + b
    if isinstance(item, (list, tuple)):
        payload = b"".join(rlp_encode(x) for x in item)
        if len(payload) < 56:
            return bytes([0xC0 + len(payload)]) + payload
        len_bytes = int_to_big_endian(len(payload))
        return bytes([0xF7 + len(len_bytes)]) + len_bytes + payload
    raise TypeError(f"Unsupported RLP type: {type(item)}")


def _rlp_decode_node(data: bytes, pos: int) -> Tuple[Any, int]:
    if pos >= len(data):
        raise ValueError("Unexpected end of RLP")
    prefix = data[pos]
    if prefix < 0x80:
        return data[pos : pos + 1], pos + 1
    if prefix <= 0xB7:
        ln = prefix - 0x80
        end = pos + 1 + ln
        if end > len(data):
            raise ValueError("RLP short string out of bounds")
        return data[pos + 1 : end], end
    if prefix <= 0xBF:
        ll = prefix - 0xB7
        ln = int.from_bytes(data[pos + 1 : pos + 1 + ll], "big")
        start = pos + 1 + ll
        end = start + ln
        if end > len(data):
            raise ValueError("RLP long string out of bounds")
        return data[start:end], end
    if prefix <= 0xF7:
        ln = prefix - 0xC0
        start = pos + 1
        end = start + ln
        if end > len(data):
            raise ValueError("RLP short list out of bounds")
        out = []
        cur = start
        while cur < end:
            el, cur = _rlp_decode_node(data, cur)
            out.append(el)
        if cur != end:
            raise ValueError("Malformed RLP list boundary")
        return out, end
    ll = prefix - 0xF7
    ln = int.from_bytes(data[pos + 1 : pos + 1 + ll], "big")
    start = pos + 1 + ll
    end = start + ln
    if end > len(data):
        raise ValueError("RLP long list out of bounds")
    out = []
    cur = start
    while cur < end:
        el, cur = _rlp_decode_node(data, cur)
        out.append(el)
    if cur != end:
        raise ValueError("Malformed RLP long list boundary")
    return out, end


def rlp_decode(data: bytes) -> Any:
    val, end = _rlp_decode_node(data, 0)
    if end != len(data):
        raise ValueError(f"Trailing bytes after RLP object: {len(data) - end}")
    return val


ANCHOR_MODEL_UPDATE_SELECTOR = keccak256(b"anchorModelUpdate(uint256,bytes32)")[:4]


def abi_encode_anchor_model_update(round_idx: int, model_hash: bytes) -> bytes:
    if len(model_hash) != 32:
        raise ValueError("model_hash must be 32 bytes")
    return ANCHOR_MODEL_UPDATE_SELECTOR + round_idx.to_bytes(32, "big") + model_hash


def abi_decode_anchor_model_update(calldata: bytes) -> Tuple[int, bytes]:
    if len(calldata) != 68:
        raise ValueError(f"Expected 68-byte calldata for anchorModelUpdate, got {len(calldata)}")
    if calldata[:4] != ANCHOR_MODEL_UPDATE_SELECTOR:
        raise ValueError(f"Unexpected function selector: 0x{calldata[:4].hex()}")
    round_idx = int.from_bytes(calldata[4:36], "big")
    model_hash = calldata[36:68]
    return round_idx, model_hash


def sign_eip155_legacy_tx(
    privkey_bytes: bytes,
    nonce: int,
    gas_price: int,
    gas_limit: int,
    to_hex: str,
    value: int,
    data: bytes,
    chain_id: int = 11155111,
) -> bytes:
    to_bytes = bytes.fromhex(to_hex.lower().replace("0x", ""))
    if len(to_bytes) != 20:
        raise ValueError("Recipient address must be 20 bytes")
    unsigned_items = [nonce, gas_price, gas_limit, to_bytes, value, data, chain_id, 0, 0]
    sighash = keccak256(rlp_encode(unsigned_items))
    r, s, recid = ecdsa_sign_recoverable(privkey_bytes, sighash)
    v = chain_id * 2 + 35 + recid
    return rlp_encode([nonce, gas_price, gas_limit, to_bytes, value, data, v, r, s])


def decode_and_recover_eip155_tx(raw_tx: bytes) -> Dict[str, Any]:
    """Decodes raw signed EIP-155 legacy tx and recovers signer wallet address."""
    fields = rlp_decode(raw_tx)
    if not isinstance(fields, list) or len(fields) != 9:
        raise ValueError("Expected 9-element RLP legacy Ethereum transaction")

    nonce = int.from_bytes(fields[0], "big") if fields[0] else 0
    gas_price = int.from_bytes(fields[1], "big") if fields[1] else 0
    gas_limit = int.from_bytes(fields[2], "big") if fields[2] else 0
    to_bytes = fields[3]
    if len(to_bytes) != 20:
        raise ValueError(f"Invalid 'to' address length: {len(to_bytes)}")
    value = int.from_bytes(fields[4], "big") if fields[4] else 0
    data = fields[5]
    v = int.from_bytes(fields[6], "big") if fields[6] else 0
    r = int.from_bytes(fields[7], "big") if fields[7] else 0
    s = int.from_bytes(fields[8], "big") if fields[8] else 0

    if v >= 35:
        chain_id = (v - 35) // 2
        recid = (v - 35) % 2
        signing_rlp = rlp_encode([nonce, gas_price, gas_limit, to_bytes, value, data, chain_id, 0, 0])
    elif v in (27, 28):
        chain_id = 0
        recid = v - 27
        signing_rlp = rlp_encode([nonce, gas_price, gas_limit, to_bytes, value, data])
    else:
        raise ValueError(f"Unsupported legacy v={v}")

    if s > SECP256K1_N // 2:
        raise ValueError("Non-canonical high-S signature rejected (EIP-2)")

    sighash = keccak256(signing_rlp)
    signer = ecrecover_address(sighash, r, s, recid)
    tx_hash = "0x" + keccak256(raw_tx).hex()

    return {
        "signer": signer,
        "nonce": nonce,
        "gas_price": gas_price,
        "gas_limit": gas_limit,
        "to": to_checksum_address(to_bytes.hex()),
        "value": value,
        "data": data,
        "chain_id": chain_id,
        "v": v,
        "r": r,
        "s": s,
        "tx_hash": tx_hash,
    }


# ---------------------------------------------------------------------------
# Merkle Tree Helper for Batched L1/L2 Provenance (Table V)
# ---------------------------------------------------------------------------

def build_merkle_root(leaves: List[bytes]) -> Tuple[bytes, List[List[bytes]]]:
    """Builds a binary Keccak-256 Merkle tree (sorted pairs for canonical verification)."""
    if not leaves:
        return b"\x00" * 32, []
    for lf in leaves:
        if len(lf) != 32:
            raise ValueError("Each leaf must be 32 bytes")
    layers: List[List[bytes]] = [list(leaves)]
    cur = list(leaves)
    while len(cur) > 1:
        if len(cur) % 2 == 1:
            cur.append(cur[-1])
        nxt = []
        for i in range(0, len(cur), 2):
            a, b = (cur[i], cur[i + 1]) if cur[i] <= cur[i + 1] else (cur[i + 1], cur[i])
            nxt.append(keccak256(a + b))
        layers.append(nxt)
        cur = nxt
    return cur[0], layers


def get_merkle_proof(layers: List[List[bytes]], index: int) -> List[bytes]:
    proof: List[bytes] = []
    idx = index
    for layer in layers[:-1]:
        work = list(layer)
        if len(work) % 2 == 1:
            work.append(work[-1])
        sib = idx ^ 1
        proof.append(work[sib])
        idx //= 2
    return proof


def verify_merkle_proof(leaf: bytes, proof: List[bytes], root: bytes) -> bool:
    cur = leaf
    for sib in proof:
        a, b = (cur, sib) if cur <= sib else (sib, cur)
        cur = keccak256(a + b)
    return cur == root
