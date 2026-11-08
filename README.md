# Authenticated Transaction-State Recovery for Blockchain-Auditable FL on Resource-Constrained BLE Sensor Nodes

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/badge/Release-v1.0.0-blue.svg)](#1-reproducibility-scope--important-notices)
[![Verification Tool](https://img.shields.io/badge/ProVerif-2.05-green.svg)](https://proverif.inria.fr/)
[![Status](https://img.shields.io/badge/Verification-All_Queries_TRUE-brightgreen.svg)]()

This repository provides the formal verification model, platform-independent C++17 client firmware core, Arduino BLE sketch, Python Edge Relay and Central Server implementations, Solidity smart contract, and automated software verification suite accompanying the manuscript:

> **"Authenticated Transaction-State Recovery for Blockchain-Auditable Federated Learning on Resource-Constrained BLE Sensor Nodes"**  
> *IEEE Sensors Journal*, 2026.  
> Authors: Md Newaz Alam, Jing Huey Khor, Nicholas Cheah Yet P'ng, Siow Yong Low, and Michail Sidorov.

**Pinned Paper Submission Release Tag:** `v1.0.0` (verify checkout via `git describe --tags --exact-match` and `git rev-parse HEAD`).

---

## 1. Reproducibility Scope & Important Notices

> **Reproducibility Note (VWW Benchmark):** The synthetic experiment included in this repository (`experiments/fl_training_eval.py --synthetic`) is an implementation smoke test and does **not** reproduce the Visual Wake Words accuracy results reported in the paper. The reported **83.2% IID** and **74.8% severe non-IID (`alpha=0.1`)** results were obtained using the paper's external COCO 2014 Visual Wake Words evaluation configuration.

> **Host Verification vs. Physical Hardware Execution:** Platform-independent embedded protocol logic (`FLClientNode`, FIPS-202 Keccak-256, RFC 6979 secp256k1/EIP-155, HMAC-SHA-256, append-only NVMC Flash page model, and dense-head SGD) was verified through the C++17 interoperability harness (`tests/cpp_interop_harness.cpp`) on the host workstation. Hardware-dependent execution results (Arduino Nano 33 BLE Sense MCU runtime, OV7675 + TFLM inference, physical `FlashIAP` wear, BLE 5.0 RF latency, and Nordic PPK II power captures) correspond to the physical testbed measurements reported in the manuscript.

> **Signing-Key Isolation vs. Hardware Enclaves:** The signing key (`SK_client`) remains locally stored on the device in on-chip NVMC Flash and is never transmitted to the Edge Relay or Central Server; physical extraction of device-resident key material (or discrete hardware secure elements / ATECC608A) is outside the considered threat model.

### Transaction Buffer vs. Serialized Size & Battery Parameter Space
- **Ethereum Transaction & BLE Frame Size (Table IV):** The firmware reserves a static **`286-B`** signed-transaction buffer (`SIGNED_TX_SIZE = 286` in `arduino_client/config.h`), corresponding to the **`13,198-B`** BLE transfer budget measured in Table IV alongside the `12,912-B` trainable dense-head parameters. Under the evaluated EIP-155 configuration, the two-argument `anchorModelUpdate(uint256,bytes32)` call serializes to **`175 B`**, yielding an actual **`13,087-B`** update payload.
- **Battery Autonomy Bounds (Section V-A):** Across the full evaluated `20–500 uA` sleep-current and `5–60 min` round-interval grid, projected autonomy spans **`7.4–111.4 days`** (`CR2032`, 220 mAh) and **`33.7–506.6 days`** (`LiPo`, 1,000 mAh), with cryptographic provenance and a 10% recovery rate reducing autonomy by at most `2.22%`.

---

## 2. Architecture & Autonomous Recovery Workflow

The protocol coordinates four principals:
1. **BLE Sensor Node (`arduino_client/`):** Executes dense-head adaptation (`[256->50->1]` ReLU+BCE SGD, `E=20`), computes `Keccak-256(M_weights)`, signs EIP-155 transactions locally using device-resident `SK_client`, streams frames over BLE ATT (`240 B` chunks), and enforces a single-outstanding-transaction lock (`tx_awaiting_resolution`) plus Eq. (3) candidate-nonce validation (`N_cand in {N_tx, N_tx + 1}`). Production hardware builds enable `USE_TFLM_CAMERA` (OV7675 + TFLM) by default.
2. **Edge Relay (`edge_relay/relay.py`):** Connects over BLE GATT (`run_ble_loop()` -> `run_connected_session()`), reassembles uplink frames, broadcasts signed transactions via Ethereum JSON-RPC, forwards complete updates to the Central Server, tracks unresolved transactions (`_pending_tx`), and **autonomously polls confirmed vs. pending nonces** (`poll_and_recover_pending()`) to defer in-mempool F4 states or dispatch 72-byte HMAC-SHA-256 recovery/resolution packets (`trigger_nonce_recovery()`).
3. **Central Server (`central_server/server.py`):** Performs Steps 9–12 off-chain dual verification (`ecrecover`, EIP-2 low-$S$, allowlist, `chain_id`, `contract_address`, ABI round/hash decode, exact `Keccak-256(M_weights)` match), immediately admits verified updates to `FedAvgCoordinator`, and polls on-chain receipts asynchronously (`BlockchainProvenanceMonitor`).
4. **Smart Contract (`smart_contract/ModelProvenance.sol`):** Warm-slot event-emitting provenance contract (`anchorModelUpdate`, `anchorMerkleRoot`).

---

## 3. Formal Security Verification (ProVerif 2.05, Table IX)

All eight distinct queries in `fl_blockchain_protocol.pv` return **`TRUE`** under ProVerif 2.05 (`~0.05 s`):

| ID | Formal Security Property | ProVerif Query Specification | Result |
|:--:|:-------------------------|:-----------------------------|:------:|
| **Q1** | Symbolic Non-Disclosure of Resync Key ($K_s$) | `query attacker(Ks)` | **TRUE** |
| **Q2** | Symbolic Non-Disclosure of Signing Key ($SK_{\mathrm{client}}$) | `query attacker(SK_client)` | **TRUE** |
| **Q3** | Injective Agreement on Authenticated Recovery Exchange | `query inj-event(ClientAcceptsResync(w,n,ctr,r)) ==> inj-event(RelaySendsResync(w,n,ctr,r))` | **TRUE** |
| **Q4** | Freshness Correspondence for Accepted Recovery Messages | `query event(FreshCounterAccepted(w,ctr)) ==> event(RelaySendsResync(w,n,ctr,r))` | **TRUE** |
| **Q5** | In-Transit Model Digest Integrity | `query event(ServerReceivesUpdate(w,m,h,n)) ==> event(ClientGeneratesUpdate(w,m,h,n))` | **TRUE** |
| **Q6** | Recovery-Message Integrity Under Uncompromised $K_s$ | `query event(ClientVerifiesResyncIntegrity(d,w,n,ctr,r,tau)) ==> event(RelayAuthenticatesResync(d,w,n,ctr,r,tau))` | **TRUE** |
| **Q7** | Injective Agreement on Encoded Client Identity | `query inj-event(ServerVerifiesClientIdentity(w,h,n)) ==> inj-event(ClientSignsTx(w,n,h))` | **TRUE** |
| **Q8** | Agreement on Encoded Model-Update Origin and Digest | `query event(ServerAcceptsFedAvgUpdate(w,h,n)) ==> event(ClientSignsTx(w,n,h))` | **TRUE** |

---

## 4. Repository Structure

```
.
├── .gitattributes / .gitignore          # LF normalization & clean build ignores
├── LICENSE                              # Apache 2.0 License
├── requirements.txt                     # Pinned Python dependencies (workstation)
├── README.md                            # Overview, scope boundaries, Table IX & commands
├── GUIDE.md                             # Step-by-step Host vs Hardware setup & dataset guide
├── fl_blockchain_protocol.pv            # Applied pi-calculus ProVerif 2.05 formal model (Q1-Q8 + Eq. 3)
├── verify.sh                            # Automated ProVerif verification runner
├── proverif_results.log                 # Verbatim ProVerif 2.05 output log
├── test_suite.py                        # One-command software & protocol verification suite
├── common/
│   └── eth_crypto.py                    # Pure-Python Keccak-256, secp256k1 ecrecover, EIP-155 RLP, ABI, Merkle
├── arduino_client/
│   ├── arduino_ble_fl_client.ino        # Production sketch (USE_TFLM_CAMERA default; -DENABLE_SYNTHETIC_SMOKE_TEST opt)
│   ├── fl_client_core.h / .cpp          # Platform-independent protocol state machine & resync (Eq. 1-3)
│   ├── config.h                         # Memory caps, UUIDs, Chain ID, dev/testbed secrets (replace via script!)
│   ├── crypto_secp256k1.h / .cpp        # FIPS-202 Keccak-256, SHA-256, HMAC, CT cmp, RFC 6979 secp256k1, EIP-155
│   ├── model_dense_head.h               # Trainable [256->50->1] dense head (12,912 int8 B) + float32 SGD
│   └── nvmc_storage.h                   # Append-only 4 KB FlashIAP / POSIX NOR-flash driver
├── edge_relay/
│   ├── relay.py                         # Bleak BLE relay + autonomous poll_and_recover_pending() recovery loop
│   ├── resync_protocol.py               # 72 B resync builder/verifier, frame unpacker & RelayCounterStore
│   ├── config.json / requirements.txt   # Relay config & pinned dependencies
├── central_server/
│   ├── server.py                        # Dual-verification endpoint (Flask + stdlib ThreadingHTTPServer)
│   ├── fedavg.py                        # Off-chain FedAvg over verified 12,912 B client weights
│   ├── blockchain_monitor.py            # Async JSON-RPC receipt monitor
│   ├── config.json / requirements.txt   # Coordinator allowlist & pinned dependencies
├── smart_contract/
│   ├── ModelProvenance.sol              # Warm-slot anchorModelUpdate & anchorMerkleRoot (Solidity ^0.8.20)
│   └── deploy.py                        # ABI selector verification & Web3 deployer
├── experiments/
│   ├── reconcile_table_iii_iv_energy.py # Table III/IV reconciliation & full Sec. V-A battery grid
│   ├── gas_cost_sensitivity.py          # Table V 1,000-round sensitivity + Keccak-256 Merkle proofs
│   ├── fault_continuity_mc.py           # Sec. V-C M=1,000 Monte Carlo continuity simulation (seed=42)
│   ├── analyze_fault_trials.py          # Table VI CSV analyzer (--csv) & aggregate summary verifier
│   ├── scalability_analysis.py          # Table VII deterministic Seq BLE / state + companion PAwR model
│   └── fl_training_eval.py              # External COCO/VWW runner (--data-dir) + explicit --synthetic smoke test
├── scripts/
│   └── generate_testbed_keys.py         # CSPRNG key/address/Ks provisioning utility
└── tests/
    └── cpp_interop_harness.cpp          # C++17 host harness (selftest, round, downlink, resync, 100 F1-F8 trials)
```

---

## 5. Quick Start & Expected Command Outputs

*(Workstation software verification does **not** require attached Arduino/PPK II hardware or external COCO datasets. Hardware flashing instructions are kept separate in [`GUIDE.md`](GUIDE.md#4-physical-arduino-hardware-setup-arduino_client).)*

```bash
# 1. Verify all 8 ProVerif formal security properties
chmod +x verify.sh && ./verify.sh

# 2. Run the one-command software reproducibility & protocol audit suite
python3 test_suite.py

# 3. Inspect individual reconciliations and experiments
python3 experiments/reconcile_table_iii_iv_energy.py
python3 experiments/gas_cost_sensitivity.py
python3 experiments/fault_continuity_mc.py
python3 experiments/analyze_fault_trials.py
python3 experiments/scalability_analysis.py
python3 smart_contract/deploy.py
python3 experiments/fl_training_eval.py --synthetic   # Implementation smoke test ONLY (non-VWW)
```

### Expected Outputs for Major Commands
- **`./verify.sh`**: prints `Verification summary:` with `RESULT ... is true.` on all 8 queries (`Q1`–`Q8`) in `~0.05 s`.
- **`python3 test_suite.py`**: runs Tests `1`–`4` (`EIP-155`, `C++17 -Wall -Wextra -Werror` compilation + `100` `F1`–`F8` trials + live HTTP `C++ <-> Relay <-> Server` autonomous recovery loop, `Tables III–VII` reconciliations, `ProVerif Q1–Q8`) and ends with `ALL SOFTWARE REPRODUCIBILITY CHECKS PASSED`.
- **`experiments/reconcile_table_iii_iv_energy.py`**: `Total Time: 6515 ms | Crypto: 308 ms (4.728% < 5%)`, `Total Energy: 739.72 mJ | Crypto: 16.58 mJ (2.241% ~ 2.2%)`, `CR2032 Full Grid: 7.4--111.4 days`, `LiPo Full Grid: 33.7--506.6 days`, `Max Autonomy Impact: 2.22%`.
- **`experiments/analyze_fault_trials.py`**: `Counts: N=100 (Recovered=65, Deferred=10, Rejected=25)`, `Weighted Mean across 65 Recovered Trials: 25.42 ms`, `Median reconstructed strictly from aggregated subgroup medians: 22.60 ms` (use `--csv <fault_trials.csv>` when auditing raw per-trial hardware timestamps yielding the empirical `22.8 ms` median).

---

## 6. External Artifacts & Dataset Licensing Notes

Some empirical/physical assets referenced in the manuscript are governed by third-party licenses or physical instrument logs and are **not redistributed** inside this Git repository:
- **Visual Wake Words / COCO 2014 Images & TFLite Backbone:** External dataset subject to the COCO Consortium Terms of Use (`https://cocodataset.org/#termsofuse`) and image-level Creative Commons licenses. See [`GUIDE.md`](GUIDE.md#5-external-vwwcoco-dataset--mobilenetv1-reproduction) for exact image selection, 5-seed evaluation commands, preprocessing, and `mobilenet_v1_025_96_int8.h` generation steps.
- **Hardware & Chain Evidence Outside Repo:** Raw Nordic PPK II `.csv` captures, physical ARM Cortex-M4 `.elf`/`.map` build artifacts, raw 100-trial hardware timestamp CSV (`fault_trials.csv`), live Sepolia transaction hashes / `solc` + Slither reports, and the original external PAwR simulator script are not bundled here; software analytical/companion models and verification harnesses are provided instead.

---

## 7. Citation & License

Licensed under the **Apache License, Version 2.0** ([`LICENSE`](LICENSE)).

```bibtex
@article{alam2026authenticated,
  author={Alam, Md Newaz and Khor, Jing Huey and P'ng, Nicholas Cheah Yet and Low, Siow Yong and Sidorov, Michail},
  journal={IEEE Sensors Journal},
  title={Authenticated Transaction-State Recovery for Blockchain-Auditable Federated Learning on Resource-Constrained BLE Sensor Nodes},
  year={2026},
  doi={10.1109/JSEN.2026.xxxxxxx}
}

@misc{alam2026proverif,
  author={Alam, Md. Newaz},
  title={{ProVerif Model for Federated Learning Blockchain Protocol}},
  year={2026},
  howpublished={\url{https://github.com/amdNewaz/proverif-newaz}},
  note={Release v1.0.0; Accessed: May 15, 2026}
}
```
