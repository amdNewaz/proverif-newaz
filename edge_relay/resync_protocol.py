"""
Authenticated Nonce Resynchronization Payload Builder & BLE Framing Helper
Paper Reference: Section III-C & Equations (1)-(2)
Constructs: m_resync = D || enc_20(W) || enc_8(N_cand) || enc_8(ctr) || enc_4(R)  (44 bytes)
Token: tau = HMAC_SHA-256(Ks, m_resync)                                          (32 bytes)
Transmits: {W, N_cand, ctr, R, tau}                                               (72 bytes)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import struct
from typing import Dict, Tuple

DOMAIN_SEPARATOR_RESYNC = b"RESY"  # Fixed 4-byte domain separator D
RESYNC_WIRE_SIZE = 72


def build_resync_payload(wallet_hex: str, n_cand: int, ctr: int, round_idx: int, ks_bytes: bytes) -> bytes:
    """
    Constructs the 72-byte binary recovery payload for transmission over BLE.
    Wire format: W(20) + Ncand(8) + ctr(8) + R(4) + tau(32) = 72 bytes.
    """
    if len(ks_bytes) != 32:
        raise ValueError(f"Ks must be 32 bytes, got {len(ks_bytes)}")
    clean_addr = wallet_hex.lower().replace("0x", "")
    w_bytes = bytes.fromhex(clean_addr)
    if len(w_bytes) != 20:
        raise ValueError(f"Wallet address must be 20 bytes, got {len(w_bytes)}")

    n_bytes = struct.pack("<Q", n_cand)
    ctr_bytes = struct.pack("<Q", ctr)
    r_bytes = struct.pack("<I", round_idx)

    # m_resync = D || enc20(W) || enc8(Ncand) || enc8(ctr) || enc4(R) (44 bytes)
    m_resync = DOMAIN_SEPARATOR_RESYNC + w_bytes + n_bytes + ctr_bytes + r_bytes
    tau = hmac.new(ks_bytes, m_resync, hashlib.sha256).digest()
    return w_bytes + n_bytes + ctr_bytes + r_bytes + tau


def verify_resync_payload(wire_payload: bytes, ks_bytes: bytes) -> Dict:
    """Validates a 72-byte recovery payload matching C++ client logic."""
    if len(wire_payload) < RESYNC_WIRE_SIZE:
        raise ValueError(f"Payload length is {len(wire_payload)} bytes, expected {RESYNC_WIRE_SIZE} bytes")

    w_bytes = wire_payload[0:20]
    n_cand = struct.unpack("<Q", wire_payload[20:28])[0]
    ctr = struct.unpack("<Q", wire_payload[28:36])[0]
    round_idx = struct.unpack("<I", wire_payload[36:40])[0]
    tau_recv = wire_payload[40:72]

    m_resync = DOMAIN_SEPARATOR_RESYNC + wire_payload[0:40]
    tau_expected = hmac.new(ks_bytes, m_resync, hashlib.sha256).digest()

    is_valid = hmac.compare_digest(tau_recv, tau_expected)
    return {
        "valid": is_valid,
        "wallet": "0x" + w_bytes.hex(),
        "n_cand": n_cand,
        "ctr": ctr,
        "round": round_idx,
    }


def unpack_ble_uplink_frame(frame: bytes) -> Tuple[int, bytes, bytes]:
    """
    Unpacks client BLE uplink frame:
    [uint16_le weights_len][uint16_le tx_len][uint32_le round][weights][signed_tx]
    Returns (round_idx, model_weights_bytes, raw_tx_bytes).
    """
    if len(frame) < 8:
        raise ValueError(f"BLE uplink frame too short ({len(frame)} bytes)")
    weights_len, tx_len, round_idx = struct.unpack("<HHI", frame[:8])
    expected = 8 + weights_len + tx_len
    if len(frame) < expected:
        raise ValueError(f"Incomplete BLE frame: got {len(frame)}, expected {expected}")
    weights = frame[8 : 8 + weights_len]
    raw_tx = frame[8 + weights_len : expected]
    return round_idx, weights, raw_tx


class RelayCounterStore:
    """Persists strictly monotonic Edge Relay counter ctr across process restarts."""

    def __init__(self, state_path: str | None = None, initial_ctr: int = 0):
        self.state_path = state_path
        self.ctr = initial_ctr
        if state_path and os.path.exists(state_path):
            with open(state_path, "r") as f:
                data = json.load(f)
            self.ctr = int(data.get("relay_counter", initial_ctr))

    def next_counter(self) -> int:
        self.ctr += 1
        if self.state_path:
            os.makedirs(os.path.dirname(os.path.abspath(self.state_path)), exist_ok=True)
            with open(self.state_path, "w") as f:
                json.dump({"relay_counter": self.ctr}, f, indent=2)
        return self.ctr
