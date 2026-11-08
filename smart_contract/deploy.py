#!/usr/bin/env python3
"""
Deployment and ABI Inspection Helper for ModelProvenance.sol.
Paper Reference: Section IV & Section V-B (Table V).
Note: Compiling ModelProvenance.sol requires external solc >= 0.8.20 (solcx / Foundry).
"""

from __future__ import annotations

import os
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from common.eth_crypto import ANCHOR_MODEL_UPDATE_SELECTOR, keccak256

try:
    from web3 import Web3
except ImportError:
    Web3 = None

ABI = [
    {"inputs": [], "stateMutability": "nonpayable", "type": "constructor"},
    {
        "inputs": [{"name": "client", "type": "address"}],
        "name": "registerClient",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function",
    },
    {
        "inputs": [
            {"name": "round", "type": "uint256"},
            {"name": "modelHash", "type": "bytes32"},
        ],
        "name": "anchorModelUpdate",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function",
    },
    {
        "inputs": [
            {"name": "round", "type": "uint256"},
            {"name": "merkleRoot", "type": "bytes32"},
            {"name": "clientCount", "type": "uint256"},
        ],
        "name": "anchorMerkleRoot",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function",
    },
    {
        "inputs": [{"name": "client", "type": "address"}],
        "name": "getLatestDigest",
        "outputs": [
            {"name": "round", "type": "uint256"},
            {"name": "modelHash", "type": "bytes32"},
        ],
        "stateMutability": "view",
        "type": "function",
    },
]


if __name__ == "__main__":
    print("[*] ModelProvenance Smart Contract Summary")
    print(f"    anchorModelUpdate(uint256,bytes32) selector : 0x{ANCHOR_MODEL_UPDATE_SELECTOR.hex()}")
    merkle_sel = keccak256(b"anchorMerkleRoot(uint256,bytes32,uint256)")[:4].hex()
    print(f"    anchorMerkleRoot(uint256,bytes32,uint256)  : 0x{merkle_sel}")
    if Web3 is not None:
        rpc_url = os.getenv("SEPOLIA_RPC_URL", "https://rpc.sepolia.org")
        w3 = Web3(Web3.HTTPProvider(rpc_url))
        print(f"    RPC Endpoint ({rpc_url}) connected: {w3.is_connected()}")
    else:
        print("    web3 package not installed in current environment; install via requirements.txt for RPC deployment.")
