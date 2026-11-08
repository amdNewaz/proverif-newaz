#!/usr/bin/env python3
"""
Edge Relay Service for Blockchain-Auditable Federated Learning
Paper Reference: Section III-B, Section III-C, Fig. 1 & Fig. 2, Table II
Platform: Standard PC (Python 3.9+, Bleak & Web3/JSON-RPC)
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
import urllib.request
from typing import Any, Dict, Optional, Tuple

import requests

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from common.eth_crypto import keccak256, rlp_decode
from edge_relay.resync_protocol import (
    RelayCounterStore,
    build_resync_payload,
    unpack_ble_uplink_frame,
)

try:
    from web3 import Web3
except ImportError:
    Web3 = None

try:
    from bleak import BleakClient, BleakScanner
except ImportError:
    BleakClient = None
    BleakScanner = None


class RPCUnavailableError(RuntimeError):
    """Raised when Ethereum JSON-RPC cannot be queried safely."""


def _json_rpc_call(rpc_url: str, method: str, params: list, timeout: float = 5.0):
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode("utf-8")
    req = urllib.request.Request(rpc_url, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    if "error" in body and body["error"]:
        raise RPCUnavailableError(f"JSON-RPC error: {body['error']}")
    return body.get("result")


class EdgeRelayService:
    def __init__(
        self,
        config_path: str,
        simulate_rpc: bool = False,
        poll_interval_s: Optional[float] = None,
        confirm_timeout_s: Optional[float] = None,
    ):
        with open(config_path, "r") as f:
            self.config = json.load(f)

        self.client_name: str = self.config["client_name"]
        self.service_uuid: str = self.config["ble_service_uuid"]
        self.char_update_uuid: str = self.config["ble_char_model_update_uuid"]
        self.char_resync_uuid: str = self.config["ble_char_resync_uuid"]
        self.char_global_uuid: str = self.config.get("ble_char_global_model_uuid", "")
        self.server_url: str = self.config["central_server_url"]
        self.global_url: str = self.config.get(
            "central_server_global_url",
            self.server_url.rsplit("/", 1)[0] + "/global_model",
        )
        self.rpc_url: str = self.config["sepolia_rpc_url"]
        self.ks_bytes: bytes = bytes.fromhex(self.config["preshared_ks_hex"])
        self.client_wallet: str = self.config["client_wallet_address"]
        self.poll_interval_s: float = float(
            poll_interval_s if poll_interval_s is not None else self.config.get("poll_interval_s", 1.0)
        )
        self.confirm_timeout_s: float = float(
            confirm_timeout_s if confirm_timeout_s is not None else self.config.get("confirm_timeout_s", 18.0)
        )

        state_file = self.config.get("state_file", "relay_state.json")
        if not os.path.isabs(state_file):
            state_file = os.path.join(os.path.dirname(config_path), state_file)
        self.counter_store = RelayCounterStore(state_path=state_file, initial_ctr=0)
        self.simulate_rpc = simulate_rpc
        self._rx_buffer = bytearray()
        self._pending_tx: Optional[Dict[str, Any]] = None
        self._w3 = Web3(Web3.HTTPProvider(self.rpc_url)) if Web3 is not None else None

    def query_blockchain_nonce(self, wallet_address: str) -> Tuple[int, int]:
        """Queries Ethereum JSON-RPC for (confirmed_nonce, pending_nonce). Never fabricates (0,0) on error."""
        if self.simulate_rpc:
            raise RPCUnavailableError("Local simulation mode does not query external RPC implicitly.")
        try:
            if self._w3 is not None:
                confirmed = self._w3.eth.get_transaction_count(wallet_address, "latest")
                pending = self._w3.eth.get_transaction_count(wallet_address, "pending")
                return int(confirmed), int(pending)
            res_conf = _json_rpc_call(self.rpc_url, "eth_getTransactionCount", [wallet_address, "latest"])
            res_pend = _json_rpc_call(self.rpc_url, "eth_getTransactionCount", [wallet_address, "pending"])
            return int(res_conf, 16), int(res_pend, 16)
        except Exception as exc:
            raise RPCUnavailableError(f"Failed to query blockchain state at {self.rpc_url}: {exc}") from exc

    def broadcast_raw_transaction(self, raw_tx_bytes: bytes) -> str:
        """Broadcasts raw signed EIP-155 transaction via JSON-RPC."""
        if self.simulate_rpc:
            return "0x" + keccak256(raw_tx_bytes).hex()
        try:
            if self._w3 is not None:
                tx_hash = self._w3.eth.send_raw_transaction(raw_tx_bytes)
                return tx_hash.hex() if hasattr(tx_hash, "hex") else str(tx_hash)
            raw_hex = "0x" + raw_tx_bytes.hex()
            result = _json_rpc_call(self.rpc_url, "eth_sendRawTransaction", [raw_hex])
            return str(result)
        except Exception as exc:
            raise RPCUnavailableError(f"Transaction broadcast failed: {exc}") from exc

    def evaluate_recovery_decision(
        self,
        wallet_address: str,
        round_idx: int,
        observed_confirmed: Optional[int] = None,
        observed_pending: Optional[int] = None,
    ) -> Tuple[bool, Optional[bytes]]:
        """
        Fig. 2 Boxes 1-4 decision logic:
        - Safe to recover ONLY if N_pending == N_confirmed.
        - Otherwise enter HOLD / safe deferral (Failure Condition F4).
        """
        if observed_confirmed is None or observed_pending is None:
            n_confirmed, n_pending = self.query_blockchain_nonce(wallet_address)
        else:
            n_confirmed, n_pending = observed_confirmed, observed_pending

        if n_pending != n_confirmed:
            return False, None

        ctr = self.counter_store.next_counter()
        payload = build_resync_payload(
            wallet_hex=wallet_address,
            n_cand=n_confirmed,
            ctr=ctr,
            round_idx=round_idx,
            ks_bytes=self.ks_bytes,
        )
        return True, payload

    def forward_update_to_server(
        self,
        round_idx: int,
        model_weights: bytes,
        raw_tx_bytes: bytes,
        tx_hash: str,
    ) -> requests.Response:
        """Forwards complete model update, full signed tx, and tx_hash to Central Server (Step 8)."""
        payload = {
            "client_wallet": self.client_wallet,
            "round": round_idx,
            "tx_signed_hex": "0x" + raw_tx_bytes.hex(),
            "tx_hash": tx_hash,
            "model_weights_hex": model_weights.hex(),
        }
        return requests.post(self.server_url, json=payload, timeout=10)

    async def trigger_nonce_recovery(self, client, round_idx: int) -> bool:
        print(f"\n[*] Querying blockchain state for {self.client_wallet}...")
        can_recover, recovery_payload = self.evaluate_recovery_decision(self.client_wallet, round_idx)
        if not can_recover or recovery_payload is None:
            print("[!] Transaction is pending in mempool (N_pending != N_confirmed). HOLD / Defer (F4).")
            return False

        print(f"[*] Transmitting {len(recovery_payload)}-byte authenticated recovery payload over BLE...")
        start_t = time.perf_counter()
        await client.write_gatt_char(self.char_resync_uuid, recovery_payload, response=True)
        recovery_lat_ms = (time.perf_counter() - start_t) * 1000.0
        print(f"[+] Recovery packet transmitted cleanly in {recovery_lat_ms:.2f} ms.")
        return True

    async def push_global_model_downlink(self, client) -> None:
        if not self.char_global_uuid:
            return
        resp = requests.get(self.global_url, timeout=10)
        resp.raise_for_status()
        body = resp.json()
        weights_hex = body.get("weights_hex", "")
        digest_hex = body.get("digest", "").replace("0x", "")
        srv_round = int(body.get("round", 1))
        if not weights_hex or len(digest_hex) != 64:
            return
        packet = srv_round.to_bytes(4, "little") + bytes.fromhex(digest_hex) + bytes.fromhex(weights_hex)
        chunk_size = 240
        for i in range(0, len(packet), chunk_size):
            await client.write_gatt_char(self.char_global_uuid, packet[i : i + chunk_size], response=True)

    @staticmethod
    def _extract_tx_nonce(raw_tx_bytes: bytes) -> Optional[int]:
        try:
            fields = rlp_decode(raw_tx_bytes)
            if isinstance(fields, list) and len(fields) >= 1:
                return int.from_bytes(fields[0], "big") if fields[0] else 0
        except Exception:
            pass
        return None

    async def handle_ble_chunk(self, _sender, data: bytearray) -> None:
        self._rx_buffer.extend(data)
        if len(self._rx_buffer) < 8:
            return
        weights_len = int.from_bytes(self._rx_buffer[0:2], "little")
        tx_len = int.from_bytes(self._rx_buffer[2:4], "little")
        expected_total = 8 + weights_len + tx_len
        if len(self._rx_buffer) < expected_total:
            return

        frame = bytes(self._rx_buffer[:expected_total])
        del self._rx_buffer[:expected_total]

        round_idx, model_weights, raw_tx_bytes = unpack_ble_uplink_frame(frame)
        tx_nonce = self._extract_tx_nonce(raw_tx_bytes)
        print(
            f"\n[+] Reassembled BLE uplink frame: Round={round_idx}, "
            f"Weights={len(model_weights)} B, TX={len(raw_tx_bytes)} B, Nonce={tx_nonce}"
        )

        broadcast_ok = False
        try:
            tx_hash = self.broadcast_raw_transaction(raw_tx_bytes)
            broadcast_ok = True
            print(f"[+] Broadcast complete: TX_hash={tx_hash}")
        except RPCUnavailableError as exc:
            print(f"[-] {exc}")
            tx_hash = "0x" + keccak256(raw_tx_bytes).hex()

        # Track pending/unresolved transaction for autonomous gateway resolution/recovery
        self._pending_tx = {
            "round": round_idx,
            "tx_nonce": tx_nonce,
            "tx_hash": tx_hash,
            "broadcast_ok": broadcast_ok,
            "sent_at": time.monotonic(),
        }

        try:
            res = self.forward_update_to_server(round_idx, model_weights, raw_tx_bytes, tx_hash)
            print(f"[+] Central Server Admission Response: {res.status_code} {res.text}")
        except requests.RequestException as exc:
            print(f"[-] Central Server unreachable: {exc}")

    async def poll_and_recover_pending(self, client) -> Optional[str]:
        """
        Autonomous gateway monitoring step (Fig. 2 + Table I):
        Checks any tracked client transaction against JSON-RPC confirmed/pending nonces
        and dispatches the 72-byte authenticated resolution/recovery message over BLE.
        """
        pending_rec = self._pending_tx
        if pending_rec is None:
            return None

        if self.simulate_rpc:
            return "SIMULATE_RPC_SKIP"

        elapsed = time.monotonic() - float(pending_rec["sent_at"])
        round_idx = int(pending_rec["round"])
        tx_nonce = pending_rec["tx_nonce"]

        try:
            confirmed, pending = self.query_blockchain_nonce(self.client_wallet)
        except RPCUnavailableError as exc:
            print(f"[!] Pending-tx poll RPC unreachable; retaining watch: {exc}")
            return "RPC_UNAVAILABLE"

        # Case 1: Transaction still in mempool -> safe deferral (F4), retry next poll
        if pending != confirmed:
            print(f"[!] Pending tx detected (confirmed={confirmed}, pending={pending}); deferring (F4).")
            return "DEFERRED_F4"

        # Wait for confirmation or eviction timeout unless initial broadcast already failed
        confirmed_on_chain = (tx_nonce is not None) and (confirmed > tx_nonce)
        timed_out_or_failed = (not pending_rec["broadcast_ok"]) or (elapsed >= self.confirm_timeout_s)
        if not confirmed_on_chain and not timed_out_or_failed:
            return "AWAITING_CONFIRMATION"

        sent = await self.trigger_nonce_recovery(client, round_idx)
        if not sent:
            return "DEFERRED_F4"

        self._pending_tx = None
        return "RECOVERED_ADVANCED" if confirmed_on_chain else "RECOVERED_REUSED"

    async def run_connected_session(
        self,
        client,
        stop_event: Optional[asyncio.Event] = None,
        max_polls: Optional[int] = None,
    ) -> None:
        """Runs active GATT notification handler + autonomous pending-tx recovery loop."""
        await client.start_notify(self.char_update_uuid, self.handle_ble_chunk)
        await self.push_global_model_downlink(client)
        print("[*] Listening for model updates with autonomous recovery polling. Press Ctrl+C to exit.")
        polls = 0
        while True:
            if stop_event is not None and stop_event.is_set():
                break
            await self.poll_and_recover_pending(client)
            polls += 1
            if max_polls is not None and polls >= max_polls:
                break
            await asyncio.sleep(self.poll_interval_s)

    async def run_ble_loop(self) -> None:
        if BleakScanner is None or BleakClient is None:
            raise RuntimeError("Python 'bleak' package is required for physical BLE transport.")
        print(f"[*] Starting Edge Relay Service (scanning for '{self.client_name}')...")
        device = await BleakScanner.find_device_by_name(self.client_name, timeout=10.0)
        if not device:
            raise RuntimeError(f"BLE Device '{self.client_name}' not found within timeout.")

        async with BleakClient(device) as client:
            print(f"[+] Connected to {device.name} ({device.address})")
            await self.run_connected_session(client)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Edge Relay Service for Blockchain-Auditable FL")
    parser.add_argument("--config", default=os.path.join(os.path.dirname(__file__), "config.json"))
    parser.add_argument("--simulate-rpc", action="store_true", help="Do not hit external JSON-RPC")
    args = parser.parse_args()

    service = EdgeRelayService(args.config, simulate_rpc=args.simulate_rpc)
    try:
        asyncio.run(service.run_ble_loop())
    except KeyboardInterrupt:
        print("\n[*] Relay terminated by user.")
    except Exception as exc:
        print(f"[-] Relay stopped: {exc}", file=sys.stderr)
        sys.exit(1)
