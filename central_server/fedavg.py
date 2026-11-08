"""
Federated Averaging (FedAvg) Coordinator
Paper Reference: Section III-B & Section V-A
Decoupled aggregation advancing immediately upon off-chain cryptographic
verification without waiting for blockchain confirmation.
"""

from __future__ import annotations

import os
import sys
from typing import Dict, List, Tuple

import numpy as np

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from common.eth_crypto import keccak256


class FedAvgCoordinator:
    def __init__(self, model_dim: int = 12912, expected_clients_per_round: int = 1):
        self.model_dim = model_dim
        self.expected_clients_per_round = expected_clients_per_round
        self.global_weights = np.zeros(model_dim, dtype=np.int8)
        self.current_round = 1
        self.round_updates: List[Tuple[str, np.ndarray, float]] = []
        self.submitted_wallets_this_round: set[str] = set()

    def has_submitted_in_round(self, client_wallet: str) -> bool:
        return client_wallet.lower() in self.submitted_wallets_this_round

    def admit_client_update(
        self,
        client_wallet: str,
        weights_bytes: bytes,
        sample_weight: float = 1.0,
    ) -> bool:
        """
        Immediately admits verified client model update upon passing Steps 9-11.
        Rejects wrong buffer sizes or duplicate submissions from the same wallet in the round.
        """
        wallet_l = client_wallet.lower()
        if wallet_l in self.submitted_wallets_this_round:
            raise ValueError(f"Duplicate update from {client_wallet} in round {self.current_round}")
        if len(weights_bytes) != self.model_dim:
            raise ValueError(f"Expected {self.model_dim} weight bytes, got {len(weights_bytes)}")

        arr = np.frombuffer(weights_bytes, dtype=np.int8).copy()
        self.round_updates.append((wallet_l, arr, float(sample_weight)))
        self.submitted_wallets_this_round.add(wallet_l)

        if self.expected_clients_per_round > 0 and len(self.round_updates) >= self.expected_clients_per_round:
            self.aggregate_round()
            return True
        return False

    def aggregate_round(self) -> np.ndarray:
        """
        Executes Federated Averaging across admitted client updates:
        M_global^{r+1} = sum(n_k * w_k) / sum(n_k)
        """
        if not self.round_updates:
            return self.global_weights

        total_w = sum(sw for _, _, sw in self.round_updates)
        accum = np.zeros(self.model_dim, dtype=np.float64)
        for _, w, sw in self.round_updates:
            accum += w.astype(np.float64) * sw

        avg = np.clip(np.rint(accum / total_w), -128, 127).astype(np.int8)
        self.global_weights = avg
        self.round_updates = []
        self.submitted_wallets_this_round.clear()
        self.current_round += 1
        return self.global_weights

    def get_global_model_package(self) -> Dict:
        raw = self.global_weights.tobytes()
        digest_hex = "0x" + keccak256(raw).hex()
        return {
            "round": self.current_round,
            "weights_length": self.model_dim,
            "digest": digest_hex,
            "weights_hex": raw.hex(),
        }
