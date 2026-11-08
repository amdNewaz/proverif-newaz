#!/usr/bin/env python3
"""
Central Server for Blockchain-Auditable Federated Learning
Paper Reference: Section III-B & Fig. 1 (Dual-Verification Workflow, Steps 9-13)
Platform: Standard PC (Python 3.9+, Flask or stdlib ThreadingHTTPServer)
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from common.eth_crypto import (
    abi_decode_anchor_model_update,
    decode_and_recover_eip155_tx,
    keccak256,
)
from central_server.blockchain_monitor import BlockchainProvenanceMonitor
from central_server.fedavg import FedAvgCoordinator

try:
    from flask import Flask, jsonify, request
except ImportError:
    Flask = None


class FedAvgVerificationService:
    """
    Core Dual-Verification Admission Engine (Fig. 1 Steps 9-13).
    Decoupled from HTTP library so tests can exercise it directly OR over HTTP.
    """

    def __init__(self, config_path: str, monitor_poll_s: float = 1.0, monitor_attempts: int = 2):
        with open(config_path, "r") as f:
            self.config = json.load(f)

        self.host: str = self.config.get("host", "127.0.0.1")
        self.port: int = int(self.config.get("port", 8000))
        self.rpc_url: str = self.config["sepolia_rpc_url"]
        self.contract_address: str = self.config["contract_address"].lower()
        self.expected_chain_id: int = int(self.config.get("chain_id", 11155111))
        self.allowlist = {addr.lower() for addr in self.config["client_allowlist"]}
        expected_clients = int(self.config.get("expected_clients_per_round", 1))

        self.coordinator = FedAvgCoordinator(model_dim=12912, expected_clients_per_round=expected_clients)
        self.monitor = BlockchainProvenanceMonitor(
            self.rpc_url,
            poll_interval_s=monitor_poll_s,
            max_attempts=monitor_attempts,
        )
        self._lock = threading.Lock()
        self.monitor_threads: list[threading.Thread] = []

    def _spawn_async_monitor(self, tx_hash: str, wallet: str, round_idx: int) -> None:
        def _runner():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                loop.run_until_complete(self.monitor.monitor_transaction(tx_hash, wallet, round_idx))
            finally:
                loop.close()

        t = threading.Thread(target=_runner, daemon=True)
        t.start()
        self.monitor_threads.append(t)

    def process_client_update(self, data: Dict[str, Any], spawn_monitor: bool = True) -> Tuple[int, Dict[str, Any]]:
        if not isinstance(data, dict):
            return 400, {"status": "REJECTED", "reason": "Missing JSON payload"}

        tx_signed_hex = str(data.get("tx_signed_hex", ""))
        weights_hex = str(data.get("model_weights_hex", ""))
        reported_wallet = str(data.get("client_wallet", "")).strip().lower()
        round_idx = data.get("round")

        if not tx_signed_hex or not weights_hex or round_idx is None:
            return 400, {"status": "REJECTED", "reason": "Missing required fields (tx_signed_hex, model_weights_hex, round)"}

        try:
            round_idx = int(round_idx)
        except (TypeError, ValueError):
            return 400, {"status": "REJECTED", "reason": "Invalid round index"}

        # Step 9: Decode raw EIP-155 tx and recover secp256k1 signer wallet address W
        try:
            raw_tx_bytes = bytes.fromhex(tx_signed_hex.lower().replace("0x", ""))
            tx_info = decode_and_recover_eip155_tx(raw_tx_bytes)
        except Exception as exc:
            return 400, {"status": "REJECTED", "reason": f"Invalid signed Ethereum tx / secp256k1 recovery failed: {exc}"}

        recovered_wallet = tx_info["signer"].lower()
        if reported_wallet and recovered_wallet != reported_wallet:
            return 403, {"status": "REJECTED", "reason": "Claimed wallet does not match recovered ECDSA signer"}

        # Verify chain ID and target smart contract
        if tx_info["chain_id"] != self.expected_chain_id:
            return 400, {"status": "REJECTED", "reason": f"Chain ID mismatch: expected {self.expected_chain_id}, got {tx_info['chain_id']}"}
        if tx_info["to"].lower() != self.contract_address:
            return 400, {"status": "REJECTED", "reason": "Transaction destination does not match ModelProvenance contract"}

        # Step 10: Verify recovered wallet in allowlist & decode anchorModelUpdate calldata
        if recovered_wallet not in self.allowlist:
            return 403, {"status": "REJECTED", "reason": f"Recovered signer {recovered_wallet} not in allowlist"}

        try:
            tx_round, tx_model_hash = abi_decode_anchor_model_update(tx_info["data"])
        except Exception as exc:
            return 400, {"status": "REJECTED", "reason": f"Invalid contract ABI calldata: {exc}"}

        if tx_round != round_idx:
            return 400, {"status": "REJECTED", "reason": f"Signed calldata round ({tx_round}) != payload round ({round_idx})"}

        # Step 11: Decode full model weights and verify Keccak-256(M_weights) == tx_model_hash
        try:
            weights_bytes = bytes.fromhex(weights_hex.lower().replace("0x", ""))
        except ValueError:
            return 400, {"status": "REJECTED", "reason": "Malformed hex in model_weights_hex"}

        if len(weights_bytes) != self.coordinator.model_dim:
            return 400, {
                "status": "REJECTED",
                "reason": f"Model weights size mismatch: expected {self.coordinator.model_dim}, got {len(weights_bytes)}",
            }

        computed_digest = keccak256(weights_bytes)
        if computed_digest != tx_model_hash:
            return 400, {"status": "REJECTED", "reason": "Keccak-256 model digest mismatch against signed transaction"}

        # Step 12: Admit verified weights to FedAvg immediately (without waiting for chain confirmation)
        with self._lock:
            if round_idx != self.coordinator.current_round:
                return 409, {
                    "status": "REJECTED",
                    "reason": f"Round mismatch: expected active round {self.coordinator.current_round}, got {round_idx}",
                }
            if self.coordinator.has_submitted_in_round(recovered_wallet):
                return 409, {"status": "REJECTED", "reason": "Duplicate submission in current round"}
            aggregated = self.coordinator.admit_client_update(recovered_wallet, weights_bytes)

        # Step 13: Spawn async blockchain provenance monitoring
        tx_hash = tx_info["tx_hash"]
        if spawn_monitor:
            self._spawn_async_monitor(tx_hash, recovered_wallet, round_idx)

        return 200, {
            "status": "ACCEPTED",
            "round": round_idx,
            "recovered_wallet": tx_info["signer"],
            "tx_nonce": tx_info["nonce"],
            "tx_hash": tx_hash,
            "model_digest": "0x" + computed_digest.hex(),
            "aggregated_round": aggregated,
            "next_round": self.coordinator.current_round,
        }

    def get_global_model(self) -> Dict[str, Any]:
        with self._lock:
            return self.coordinator.get_global_model_package()


def create_http_server(service: FedAvgVerificationService) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, status_code: int, payload: Dict[str, Any]):
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path == "/api/v1/global_model":
                self._send_json(200, service.get_global_model())
            else:
                self._send_json(404, {"error": "Not found"})

        def do_POST(self):
            if self.path != "/api/v1/update":
                self._send_json(404, {"error": "Not found"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length)
            try:
                data = json.loads(raw_body.decode("utf-8"))
            except Exception:
                self._send_json(400, {"status": "REJECTED", "reason": "Invalid JSON"})
                return
            status_code, resp = service.process_client_update(data)
            self._send_json(status_code, resp)

        def log_message(self, format, *args):
            return

    return ThreadingHTTPServer((service.host, service.port), Handler)


def build_flask_app(service: FedAvgVerificationService):
    app = Flask(__name__)

    @app.route("/api/v1/update", methods=["POST"])
    def handle_update():
        data = request.get_json(force=True, silent=True)
        code, resp = service.process_client_update(data)
        return jsonify(resp), code

    @app.route("/api/v1/global_model", methods=["GET"])
    def handle_global():
        return jsonify(service.get_global_model()), 200

    return app


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Central Server Coordinator")
    parser.add_argument("--config", default=os.path.join(os.path.dirname(__file__), "config.json"))
    parser.add_argument("--use-stdlib-http", action="store_true", help="Force stdlib HTTP server even if Flask is installed")
    args = parser.parse_args()

    svc = FedAvgVerificationService(args.config)
    print(f"[*] Starting Central Server on http://{svc.host}:{svc.port}")
    print(f"[*] Configured Client Allowlist: {sorted(svc.allowlist)}")

    if Flask is not None and not args.use_stdlib_http:
        app = build_flask_app(svc)
        app.run(host=svc.host, port=svc.port, debug=False)
    else:
        srv = create_http_server(svc)
        print("[*] Running built-in ThreadingHTTPServer backend.")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            srv.shutdown()
