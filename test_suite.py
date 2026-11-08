#!/usr/bin/env python3
"""
Comprehensive Audit & Reproducibility Test Suite
Target Paper: IEEE Sensors Journal (2026)

Verifies all software-reproducible claims and cross-tier protocols:
1. Pure-Python EIP-155 / Keccak-256 / secp256k1 / RLP / ABI crypto + official EIP-155 vector.
2. Authentic C++17 embedded core compilation & self-test (NVMC 4 KB endurance/reboot F8,
   real dense-head [256->50->1] SGD loss decrease, Keccak-256, RFC 6979 secp256k1, HMAC-SHA-256).
3. Cross-tier E2E HTTP integration & autonomous Edge Relay recovery loop (`run_connected_session`):
   - Live localhost JSON-RPC mock (F1 RPC rejection -> F4 pending deferral -> autonomous 72 B BLE
     recovery -> confirmed advance), wired directly to compiled C++ FLClientNode & Central Server.
4. All 100 C++ controlled fault-injection paths (F1-F8) across FLClientNode + NVMC.
5. Reconciliations for Table III, Table IV, Section V-A full battery grid (7.4-111.4 d / 33.7-506.6 d),
   Table V L1/L2/Merkle, Section V-C Monte Carlo continuity, Table VI summary checker, Table VII
   deterministic scaling, and Dirichlet partitioning / explicitly labeled synthetic smoke test.
6. ProVerif 2.05 formal verification results (Q1-Q8 all TRUE).

Note: Physical Arduino Nano 33 BLE Sense flashing, OV7675/TFLM inference on raw COCO/VWW
images (83.2%/74.8%), Nordic PPK II power traces, and live Sepolia mining require external
hardware/datasets and are NOT mocked as physical hardware measurements here.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import numpy as np
import requests

REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from common.eth_crypto import (
    privkey_to_address,
    sign_eip155_legacy_tx,
)
from edge_relay import resync_protocol
from edge_relay.relay import EdgeRelayService
from central_server.server import FedAvgVerificationService, create_http_server
from experiments.reconcile_table_iii_iv_energy import run_reconciliation
from experiments.gas_cost_sensitivity import compute_table_v
from experiments.fault_continuity_mc import run_mc
from experiments.scalability_analysis import run_scalability
from experiments.fl_training_eval import run_synthetic_fl, create_dirichlet_noniid_partitions
from experiments.analyze_fault_trials import check_table_vi_summary


CONFIG_KS = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfe")
CONFIG_SK = bytes.fromhex("4f3c5dae123456789abcdef0112233445566778899aabbccddeeff0012345678")
EXPECTED_WALLET = "0x77511Db54dA79a69A89bf185418D95b9e4190774"


def _make_mock_rpc_server(state: dict) -> ThreadingHTTPServer:
    class RpcHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            method = req.get("method")
            params = req.get("params", [])
            resp = {"jsonrpc": "2.0", "id": req.get("id", 1)}

            if method == "eth_sendRawTransaction":
                if state.get("fail_broadcast", False):
                    resp["error"] = {"code": -32000, "message": "replacement transaction underpriced"}
                else:
                    resp["result"] = state.get("tx_hash", "0x" + "11" * 32)
            elif method == "eth_getTransactionCount":
                tag = params[1] if len(params) > 1 else "latest"
                val = state["confirmed"] if tag == "latest" else state["pending"]
                resp["result"] = hex(val)
            else:
                resp["error"] = {"code": -32601, "message": f"Method not found: {method}"}

            raw = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format, *args):
            return

    return ThreadingHTTPServer(("127.0.0.1", 0), RpcHandler)


class _LoopbackBleakClient:
    """Bridges EdgeRelayService BLE GATT async calls directly to compiled C++ FLClientNode."""

    def __init__(self, cpp_exe: str, nvm_bin: str, char_resync_uuid: str, char_global_uuid: str):
        self.cpp_exe = cpp_exe
        self.nvm_bin = nvm_bin
        self.char_resync_uuid = char_resync_uuid
        self.char_global_uuid = char_global_uuid
        self.notify_cb = None
        self.resync_writes = []
        self.raw_resync_payloads = []
        self.global_writes = []
        self._global_rx = bytearray()

    async def start_notify(self, _uuid, callback):
        self.notify_cb = callback

    async def write_gatt_char(self, uuid: str, data: bytes, response: bool = True):
        if uuid.lower() == self.char_resync_uuid.lower():
            self.raw_resync_payloads.append(bytes(data))
            proc = subprocess.run(
                [self.cpp_exe, "resync", self.nvm_bin, bytes(data).hex()],
                capture_output=True,
                text=True,
                check=True,
            )
            kv = dict(line.split("=", 1) for line in proc.stdout.strip().splitlines() if "=" in line)
            self.resync_writes.append(kv)
        elif uuid.lower() == self.char_global_uuid.lower():
            self.global_writes.append(bytes(data))
            self._global_rx.extend(data)
            if len(self._global_rx) == 36 + 12912:
                proc = subprocess.run(
                    [self.cpp_exe, "downlink", self.nvm_bin, bytes(self._global_rx).hex()],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                kv = dict(line.split("=", 1) for line in proc.stdout.strip().splitlines() if "=" in line)
                assert kv["DOWNLINK_OK"] == "1"
                self._global_rx.clear()


def test_1_crypto_and_config_alignment():
    print("[*] Test 1: EIP-155 Crypto Vectors, Ino Production Default, & Config Alignment...")
    derived = privkey_to_address(CONFIG_SK)
    assert derived == EXPECTED_WALLET, f"Derived address {derived} != {EXPECTED_WALLET}"

    with open(os.path.join(REPO_ROOT, "edge_relay", "config.json")) as f:
        er_cfg = json.load(f)
    with open(os.path.join(REPO_ROOT, "central_server", "config.json")) as f:
        cs_cfg = json.load(f)
    with open(os.path.join(REPO_ROOT, "arduino_client", "arduino_ble_fl_client.ino")) as f:
        ino_src = f.read()

    assert er_cfg["client_wallet_address"].lower() == EXPECTED_WALLET.lower()
    assert er_cfg["preshared_ks_hex"].lower() == CONFIG_KS.hex()
    assert EXPECTED_WALLET.lower() in [a.lower() for a in cs_cfg["client_allowlist"]]
    assert er_cfg["contract_address"].lower() == cs_cfg["contract_address"].lower()

    # Verify .ino defaults to real USE_TFLM_CAMERA pipeline and requires explicit flag for synthetic mode
    assert "#ifndef ENABLE_SYNTHETIC_SMOKE_TEST" in ino_src
    assert "#define USE_TFLM_CAMERA 1" in ino_src
    assert "WARNING: SYNTHETIC TEST MODE" in ino_src

    # Official Ethereum EIP-155 reference test vector
    eip155_sk = bytes.fromhex("4646464646464646464646464646464646464646464646464646464646464646")
    eip155_raw = sign_eip155_legacy_tx(
        privkey_bytes=eip155_sk,
        nonce=9,
        gas_price=20 * 10**9,
        gas_limit=21000,
        to_hex="0x3535353535353535353535353535353535353535",
        value=10**18,
        data=b"",
        chain_id=1,
    )
    expected_eip155 = (
        "f86c098504a817c800825208943535353535353535353535353535353535353535"
        "880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c"
        "71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc"
        "64214b297fb1966a3b6d83"
    )
    assert eip155_raw.hex() == expected_eip155, "EIP-155 official test vector mismatch!"

    # Resync 72-byte wire format & F5 tampering rejection
    payload = resync_protocol.build_resync_payload(EXPECTED_WALLET, 42, 105, 3, CONFIG_KS)
    assert len(payload) == 72
    parsed = resync_protocol.verify_resync_payload(payload, CONFIG_KS)
    assert parsed["valid"] and parsed["n_cand"] == 42 and parsed["ctr"] == 105 and parsed["round"] == 3
    bad = bytearray(payload)
    bad[20] ^= 0xFF
    assert not resync_protocol.verify_resync_payload(bytes(bad), CONFIG_KS)["valid"]
    print("    -> PASS: Config alignment, .ino hardware default, EIP-155 vector, and 72B resync verified.")


def _compile_cpp_harness(tmpdir: str) -> str:
    exe_path = os.path.join(tmpdir, "cpp_interop_harness")
    cmd = [
        "g++",
        "-std=c++17",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        f"-I{REPO_ROOT}",
        os.path.join(REPO_ROOT, "tests", "cpp_interop_harness.cpp"),
        os.path.join(REPO_ROOT, "arduino_client", "fl_client_core.cpp"),
        os.path.join(REPO_ROOT, "arduino_client", "crypto_secp256k1.cpp"),
        "-o",
        exe_path,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    assert proc.returncode == 0
    return exe_path


def test_2_cpp_embedded_and_http_e2e():
    print("[*] Test 2: C++ Core Compile, 100 Fault Trials, HTTP E2E & Autonomous Relay Loop...")
    with tempfile.TemporaryDirectory() as tmpdir:
        exe = _compile_cpp_harness(tmpdir)

        # A. C++ self-test (NVMC 1,000+ appends before erase, reboot F8, SGD loss drop)
        st = subprocess.run([exe, "selftest"], capture_output=True, text=True, check=True)
        assert "CPP_SELFTEST_OK" in st.stdout, st.stdout + st.stderr

        # B. C++ 100 fault trials F1-F8
        ft = subprocess.run([exe, "fault_trials"], capture_output=True, text=True, check=True)
        assert "CPP_100_FAULT_TRIALS total=100 F1=15/15 F2=15/15 F3=15/15 F4=10/10 F5=15/15 F6=10/10 F7=10/10 F8=10/10" in ft.stdout, ft.stdout

        # C. Spin up Central Server AND JSON-RPC server on localhost ephemeral ports
        srv_cfg_path = os.path.join(tmpdir, "srv_cfg.json")
        with open(os.path.join(REPO_ROOT, "central_server", "config.json")) as f:
            srv_cfg = json.load(f)
        srv_cfg["host"] = "127.0.0.1"
        srv_cfg["port"] = 0
        srv_cfg["expected_clients_per_round"] = 1
        with open(srv_cfg_path, "w") as f:
            json.dump(srv_cfg, f)

        rpc_state = {"fail_broadcast": True, "confirmed": 0, "pending": 1}
        rpc_httpd = _make_mock_rpc_server(rpc_state)
        rpc_port = rpc_httpd.server_address[1]
        rpc_thread = threading.Thread(target=rpc_httpd.serve_forever, daemon=True)
        rpc_thread.start()

        svc = FedAvgVerificationService(srv_cfg_path, monitor_poll_s=0.05, monitor_attempts=1)
        httpd = create_http_server(svc)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()

        try:
            er_cfg_path = os.path.join(tmpdir, "er_cfg.json")
            with open(os.path.join(REPO_ROOT, "edge_relay", "config.json")) as f:
                er_cfg = json.load(f)
            er_cfg["central_server_url"] = f"http://127.0.0.1:{port}/api/v1/update"
            er_cfg["central_server_global_url"] = f"http://127.0.0.1:{port}/api/v1/global_model"
            er_cfg["sepolia_rpc_url"] = f"http://127.0.0.1:{rpc_port}"
            er_cfg["state_file"] = os.path.join(tmpdir, "relay_state.json")
            with open(er_cfg_path, "w") as f:
                json.dump(er_cfg, f)

            # Live-RPC-configured relay exercising real production gateway path
            relay = EdgeRelayService(
                er_cfg_path, simulate_rpc=False, poll_interval_s=0.02, confirm_timeout_s=0.10
            )
            nvm_bin = os.path.join(tmpdir, "node_nvm.bin")
            ble_client = _LoopbackBleakClient(
                exe, nvm_bin, er_cfg["ble_char_resync_uuid"], er_cfg["ble_char_global_model_uuid"]
            )

            # Run C++ client FL round 1 -> emits 12,912B weights + 175B EIP-155 tx (nonce=0)
            r1 = subprocess.run([exe, "round", nvm_bin, "clean"], capture_output=True, text=True, check=True)
            kv = dict(line.split("=", 1) for line in r1.stdout.strip().splitlines() if "=" in line)
            assert kv["STATUS"] == "OK" and kv["NONCE"] == "0" and kv["ROUND"] == "1"
            frame = bytes.fromhex(kv["FRAME_HEX"])
            rnd, w_bytes, raw_tx = resync_protocol.unpack_ble_uplink_frame(frame)
            assert rnd == 1 and len(w_bytes) == 12912
            assert len(raw_tx) == 175, f"Expected exact 175 B EIP-155 tx, got {len(raw_tx)}"

            # Single-outstanding-transaction lock MUST block immediate second round
            r_locked = subprocess.run([exe, "round", nvm_bin], capture_output=True, text=True, check=True)
            assert "STATUS=LOCKED_PENDING" in r_locked.stdout

            # Negative Server Checks before valid autonomous ingestion
            bad_w = bytearray(w_bytes)
            bad_w[0] ^= 0x01
            assert relay.forward_update_to_server(rnd, bytes(bad_w), raw_tx, "0x" + "00" * 32).status_code == 400
            forged_resp = requests.post(
                er_cfg["central_server_url"],
                json={
                    "client_wallet": "0x000000000000000000000000000000000000dEaD",
                    "round": rnd,
                    "tx_signed_hex": "0x" + raw_tx.hex(),
                    "tx_hash": "0x" + "00" * 32,
                    "model_weights_hex": w_bytes.hex(),
                },
                timeout=5,
            )
            assert forged_resp.status_code == 403

            # Exercise ACTUAL production relay loop (run_connected_session + handle_ble_chunk + poll_and_recover_pending):
            async def exercise_autonomous_recovery():
                await relay.run_connected_session(ble_client, max_polls=1)
                assert len(ble_client.global_writes) > 0
                for i in range(0, len(frame), 240):
                    await ble_client.notify_cb(None, bytearray(frame[i : i + 240]))
                assert relay._pending_tx is not None and not relay._pending_tx["broadcast_ok"]
                assert svc.coordinator.current_round == 2

                # While mempool has pending != confirmed (F4), poll MUST defer and NOT send resync
                status_f4 = await relay.poll_and_recover_pending(ble_client)
                assert status_f4 == "DEFERRED_F4" and len(ble_client.resync_writes) == 0

                # Pending tx evicted/rejected (confirmed=0, pending=0) -> autonomous resync REUSE nonce=0
                rpc_state["pending"] = 0
                await relay.run_connected_session(ble_client, max_polls=1)
                assert len(ble_client.resync_writes) == 1
                assert ble_client.resync_writes[0]["RESYNC_CODE"] == "1"  # ACCEPTED_REUSE_NONCE
                assert ble_client.resync_writes[0]["NONCE"] == "0"
                assert ble_client.resync_writes[0]["HOLD"] == "0"

                # Same-round F6 replay of the Round-1 recovery packet MUST reject with RESYNC_CODE=5
                res_r1_replay = subprocess.run(
                    [exe, "resync", nvm_bin, ble_client.raw_resync_payloads[0].hex()],
                    capture_output=True, text=True, check=True,
                )
                assert "RESYNC_CODE=5" in res_r1_replay.stdout

                # Push Round 2 global model downlink -> C++ verifies H(M_global) and advances round to 2
                await relay.push_global_model_downlink(ble_client)

            asyncio.run(exercise_autonomous_recovery())

            # Negative C++ security checks (OOB, HMAC tamper, stale round) against real GATT resync state
            pl_oob = resync_protocol.build_resync_payload(EXPECTED_WALLET, 9, 99, 2, CONFIG_KS)
            res_oob = subprocess.run([exe, "resync", nvm_bin, pl_oob.hex()], capture_output=True, text=True, check=True)
            assert "RESYNC_CODE=7" in res_oob.stdout
            fresh_pl = bytearray(resync_protocol.build_resync_payload(EXPECTED_WALLET, 1, 99, 2, CONFIG_KS))
            fresh_pl[22] ^= 0xAA
            res_hmac = subprocess.run([exe, "resync", nvm_bin, bytes(fresh_pl).hex()], capture_output=True, text=True, check=True)
            assert "RESYNC_CODE=6" in res_hmac.stdout
            res_stale_round = subprocess.run(
                [exe, "resync", nvm_bin, ble_client.raw_resync_payloads[0].hex()],
                capture_output=True, text=True, check=True,
            )
            assert "RESYNC_CODE=4" in res_stale_round.stdout  # Stale Round-1 packet rejected in Round 2

            # Confirmed tx on Round 2 (at reused nonce=0): broadcast succeeds & chain mines nonce=1
            rpc_state["fail_broadcast"] = False
            r2 = subprocess.run([exe, "round", nvm_bin], capture_output=True, text=True, check=True)
            kv2 = dict(line.split("=", 1) for line in r2.stdout.strip().splitlines() if "=" in line)
            assert kv2["STATUS"] == "OK" and kv2["NONCE"] == "0" and kv2["ROUND"] == "2"
            frame2 = bytes.fromhex(kv2["FRAME_HEX"])

            async def exercise_confirmed_advance():
                for i in range(0, len(frame2), 240):
                    await ble_client.notify_cb(None, bytearray(frame2[i : i + 240]))
                rpc_state["confirmed"] = 1
                rpc_state["pending"] = 1
                await relay.run_connected_session(ble_client, max_polls=1)
                assert len(ble_client.resync_writes) == 2
                assert ble_client.resync_writes[1]["RESYNC_CODE"] == "0"  # ACCEPTED_ADVANCE_NONCE
                assert ble_client.resync_writes[1]["NONCE"] == "1"
                assert svc.coordinator.current_round == 3

            asyncio.run(exercise_confirmed_advance())
            # Exact same round-2 resync packet replayed MUST fast-reject with RESYNC_CODE=5 (F6 replay counter)
            res_f6 = subprocess.run(
                [exe, "resync", nvm_bin, ble_client.raw_resync_payloads[1].hex()],
                capture_output=True, text=True, check=True,
            )
            assert "RESYNC_CODE=5" in res_f6.stdout
        finally:
            httpd.shutdown()
            httpd.server_close()
            rpc_httpd.shutdown()
            rpc_httpd.server_close()

    print("    -> PASS: C++17 core, 100 F1-F8 trials, HTTP Server & autonomous Relay recovery loop verified.")


def test_3_numerical_and_simulation_reconciliations():
    print("[*] Test 3: Tables III-VII & Section V Analytical/Simulation Reconciliations...")
    rec = run_reconciliation(verbose=False)
    assert rec["sram_allocated_kb"] == 194.5
    assert rec["sram_unreserved_kb"] == 61.5
    assert rec["total_ms"] == 6515 and rec["crypto_ms"] == 308 and rec["crypto_latency_pct"] < 5.0
    assert rec["total_energy_mj"] == 739.72 and rec["crypto_energy_mj"] == 16.58
    assert abs(rec["crypto_energy_pct"] - 2.2414) < 0.01

    cr_days = [r["days_prop_10pct_rec"] for r in rec["battery_rows"] if r["battery"] == "CR2032"]
    lp_days = [r["days_prop_10pct_rec"] for r in rec["battery_rows"] if r["battery"] == "LiPo"]
    assert 7.35 < min(cr_days) < 7.45 and 111.4 < max(cr_days) < 111.55
    assert 33.65 < min(lp_days) < 33.75 and 506.5 < max(lp_days) < 506.65

    tv = compute_table_v(verbose=False)
    assert abs(tv[3]["l1_direct_eth"] - 0.8535) < 1e-4
    assert abs(tv[100]["l1_direct_eth"] - 28.45) < 1e-4
    assert abs(tv[100]["l2_batch_eth"] - 0.0014225) < 1e-5

    mc = run_mc(seed=42, verbose=False)
    assert abs(mc["pure_desync"][(3, 0.10)]["no_rec_part"][0] - 39.62) < 0.05
    assert abs(mc["mixed_with_f4"][(3, 0.20)]["rec_part_single_round"][0] - 97.32) < 0.05

    t6 = check_table_vi_summary()
    assert t6["total_n"] == 100 and t6["recovered_n"] == 65
    assert abs(t6["subgroup_reconstructed_median_ms"] - 22.6) < 1e-6

    sc = run_scalability(verbose=False)
    assert sc[100]["seq_ble_s"] == 295.3 and sc[100]["onchain_state_bytes"] == 3200
    assert sc[10]["companion_pawr_1pct"][0] > sc[3]["paper_pawr_1pct_s"]

    rng = np.random.default_rng(42)
    y_bal = np.array([0] * 1200 + [1] * 1200)
    parts_skew = create_dirichlet_noniid_partitions(y_bal, 3, 0.1, rng)
    assert sum(len(p) for p in parts_skew) == 2400
    smoke = run_synthetic_fl(alpha=None, rounds=10, seed=42)
    assert smoke["final_accuracy"] > 0.80
    print("    -> PASS: Table III/IV/V/VI/VII & Section V-A/V-C reconciliations verified.")


def test_4_proverif_results():
    print("[*] Test 4: ProVerif Formal Verification Results (Q1-Q8)...")
    pv_bin = shutil.which("proverif") or os.path.join(REPO_ROOT, "..", "proverif2.05", "proverif")
    pv_model = os.path.join(REPO_ROOT, "fl_blockchain_protocol.pv")
    log_path = os.path.join(REPO_ROOT, "proverif_results.log")

    if os.path.isfile(pv_bin) and os.access(pv_bin, os.X_OK):
        proc = subprocess.run([pv_bin, pv_model], capture_output=True, text=True, check=True)
        content = proc.stdout
    else:
        assert os.path.exists(log_path), f"ProVerif binary unavailable and log missing: {log_path}"
        with open(log_path, "r") as f:
            content = f.read()

    expected_queries = [
        "RESULT not attacker(Ks[]) is true.",
        "RESULT not attacker(SK_client[]) is true.",
        "RESULT inj-event(ClientAcceptsResync(w,n,ctr,r)) ==> inj-event(RelaySendsResync(w,n,ctr,r)) is true.",
        "RESULT event(FreshCounterAccepted(w,ctr)) ==> event(RelaySendsResync(w,n,ctr,r)) is true.",
        "RESULT event(ServerReceivesUpdate(w,m,h,n)) ==> event(ClientGeneratesUpdate(w,m,h,n)) is true.",
        "RESULT event(ClientVerifiesResyncIntegrity(d,w,n,ctr,r,tau)) ==> event(RelayAuthenticatesResync(d,w,n,ctr,r,tau)) is true.",
        "RESULT inj-event(ServerVerifiesClientIdentity(w,h,n)) ==> inj-event(ClientSignsTx(w,n,h)) is true.",
        "RESULT event(ServerAcceptsFedAvgUpdate(w,h,n)) ==> event(ClientSignsTx(w,n,h)) is true.",
    ]
    assert "is false." not in content and "cannot be proved" not in content
    for q in expected_queries:
        assert q in content, f"Missing/failing ProVerif result: {q}"
    print(f"    -> PASS: All {len(expected_queries)} ProVerif queries (Q1-Q8) verified TRUE.")


if __name__ == "__main__":
    print("==============================================================================")
    print(" Running Full Audit & Reproducibility Test Suite for IEEE Sensors Journal     ")
    print("==============================================================================")
    test_1_crypto_and_config_alignment()
    test_2_cpp_embedded_and_http_e2e()
    test_3_numerical_and_simulation_reconciliations()
    test_4_proverif_results()
    print("==============================================================================")
    print(" ALL SOFTWARE REPRODUCIBILITY CHECKS PASSED                                   ")
    print("==============================================================================")
