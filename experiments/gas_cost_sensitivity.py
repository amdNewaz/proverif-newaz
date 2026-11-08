#!/usr/bin/env python3
"""
Reproduces Table V (Projected 1,000-Round Anchoring Gas & ETH Cost Sensitivity)
from measured steady-state 28,450 gas/update, and verifies Merkle-batch root & proofs.
"""

from __future__ import annotations

import os
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from common.eth_crypto import build_merkle_root, get_merkle_proof, keccak256, verify_merkle_proof

GAS_PER_TX = 28450
ROUNDS = 1000
L1_GWEI = 10.0
L2_GWEI = 0.05


def compute_table_v(verbose: bool = True) -> dict:
    results = {}
    if verbose:
        print("=== Table V: 1,000-Round Anchoring Sensitivity (Base=28,450 gas/tx) ===")
    for n in [3, 25, 100]:
        direct_gas = n * GAS_PER_TX * ROUNDS
        batch_gas = GAS_PER_TX * ROUNDS
        row = {
            "l1_direct_gas_m": direct_gas / 1e6,
            "l1_direct_eth": direct_gas * L1_GWEI * 1e-9,
            "l1_batch_gas_m": batch_gas / 1e6,
            "l1_batch_eth": batch_gas * L1_GWEI * 1e-9,
            "l2_direct_eth": direct_gas * L2_GWEI * 1e-9,
            "l2_batch_eth": batch_gas * L2_GWEI * 1e-9,
            "batch_savings_pct": 100.0 * (1.0 - batch_gas / direct_gas),
        }
        results[n] = row
        if verbose:
            print(
                f"N={n:3d} | L1 Direct: {row['l1_direct_gas_m']:7.2f}M ({row['l1_direct_eth']:.3f} ETH) | "
                f"L1 Batch: {row['l1_batch_gas_m']:.2f}M ({row['l1_batch_eth']:.3f} ETH, -{row['batch_savings_pct']:.1f}%) | "
                f"L2 Direct: {row['l2_direct_eth']:.3f} ETH | L2 Batch: {row['l2_batch_eth']:.4f} ETH"
            )

    # Verify actual Merkle batch construction + inclusion proof for N=25 leaves
    leaves = [keccak256(f"client-{i}-round-1".encode()) for i in range(25)]
    root, layers = build_merkle_root(leaves)
    for i, leaf in enumerate(leaves):
        proof = get_merkle_proof(layers, i)
        assert verify_merkle_proof(leaf, proof, root)
    if verbose:
        print(f"[+] Verified Merkle-batch root & 25 inclusion proofs (Root=0x{root.hex()[:16]}...)")
    return results


if __name__ == "__main__":
    compute_table_v(verbose=True)
