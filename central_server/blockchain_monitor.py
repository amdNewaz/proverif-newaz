"""
Asynchronous Blockchain Provenance Monitor
Paper Reference: Section III-B (Step 13) & Fig. 1
Decoupled verification: FedAvg proceeds immediately while this monitor asynchronously
polls Ethereum JSON-RPC for transaction inclusion receipt.
"""

from __future__ import annotations

import asyncio
import json
import time
import urllib.request
from typing import Dict, List

try:
    from web3 import Web3
except ImportError:
    Web3 = None


class BlockchainProvenanceMonitor:
    def __init__(self, rpc_url: str, poll_interval_s: float = 2.0, max_attempts: int = 5):
        self.rpc_url = rpc_url
        self.poll_interval_s = poll_interval_s
        self.max_attempts = max_attempts
        self.w3 = Web3(Web3.HTTPProvider(rpc_url)) if Web3 is not None else None
        self.provenance_log: List[Dict] = []

    def _fetch_receipt_raw_rpc(self, tx_hash_hex: str):
        payload = json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_getTransactionReceipt",
            "params": [tx_hash_hex],
        }).encode("utf-8")
        req = urllib.request.Request(
            self.rpc_url,
            data=payload,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        return body.get("result")

    async def monitor_transaction(self, tx_hash_hex: str, client_wallet: str, round_idx: int) -> Dict:
        """
        Asynchronously polls Ethereum JSON-RPC for transaction receipt.
        Honesty policy: never marks an unreachable RPC tx as confirmed.
        """
        start_time = time.perf_counter()
        last_error = None

        for _ in range(self.max_attempts):
            try:
                if self.w3 is not None and self.w3.is_connected():
                    receipt = self.w3.eth.get_transaction_receipt(tx_hash_hex)
                    if receipt is not None:
                        elapsed = time.perf_counter() - start_time
                        status = "CONFIRMED" if receipt.status == 1 else "REVERTED"
                        entry = {
                            "client": client_wallet,
                            "round": round_idx,
                            "tx_hash": tx_hash_hex,
                            "status": status,
                            "block": int(receipt.blockNumber),
                            "elapsed_s": round(elapsed, 3),
                        }
                        self.provenance_log.append(entry)
                        return entry
                else:
                    receipt = self._fetch_receipt_raw_rpc(tx_hash_hex)
                    if receipt is not None:
                        elapsed = time.perf_counter() - start_time
                        st_int = int(receipt.get("status", "0x0"), 16)
                        status = "CONFIRMED" if st_int == 1 else "REVERTED"
                        blk = int(receipt.get("blockNumber", "0x0"), 16)
                        entry = {
                            "client": client_wallet,
                            "round": round_idx,
                            "tx_hash": tx_hash_hex,
                            "status": status,
                            "block": blk,
                            "elapsed_s": round(elapsed, 3),
                        }
                        self.provenance_log.append(entry)
                        return entry
            except Exception as exc:
                last_error = str(exc)

            await asyncio.sleep(self.poll_interval_s)

        elapsed = time.perf_counter() - start_time
        entry = {
            "client": client_wallet,
            "round": round_idx,
            "tx_hash": tx_hash_hex,
            "status": "UNCONFIRMED_RPC_OFFLINE" if last_error else "PENDING_TIMEOUT",
            "error": last_error,
            "elapsed_s": round(elapsed, 3),
        }
        self.provenance_log.append(entry)
        return entry
