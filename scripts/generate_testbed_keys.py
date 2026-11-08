#!/usr/bin/env python3
"""
Generate fresh secp256k1 signing keys and pre-shared recovery keys Ks
for new BLE sensor nodes so development keys are never reused in deployment.
"""

from __future__ import annotations

import os
import secrets
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from common.eth_crypto import SECP256K1_N, privkey_to_address


def generate_node_credentials():
    while True:
        sk_bytes = secrets.token_bytes(32)
        sk_int = int.from_bytes(sk_bytes, "big")
        if 1 <= sk_int < SECP256K1_N:
            break
    ks_bytes = secrets.token_bytes(32)
    wallet = privkey_to_address(sk_bytes)
    return {
        "wallet_address": wallet,
        "client_secp256k1_sk_hex": sk_bytes.hex(),
        "preshared_ks_hex": ks_bytes.hex(),
    }


if __name__ == "__main__":
    creds = generate_node_credentials()
    print("# Generated Device Credentials (keep SK_client on MCU and Ks on MCU + ER only)")
    print(f"Wallet Address : {creds['wallet_address']}")
    print(f"SK_client (hex): {creds['client_secp256k1_sk_hex']}")
    print(f"Ks (hex)       : {creds['preshared_ks_hex']}")
