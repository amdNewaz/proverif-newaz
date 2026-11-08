# Complete Setup, Host Audit, and Hardware Testbed Guide

This guide strictly separates **host-side workstation software verification** (reproducible out-of-the-box without external sensors or datasets) from **physical hardware deployment** and **external VWW dataset evaluation**.

> **Security Warning (Development Testbed Keys):** Default secrets (`CLIENT_SECP256K1_SK`, `PRESHARED_KS`) in `arduino_client/config.h` and `edge_relay/config.json` (corresponding to wallet `0x77511Db54dA79a69A89bf185418D95b9e4190774`) are **example/prototype keys only**. Do **not** deploy them with real funds or production sensors. Provision fresh credentials per device via:
> ```bash
> python3 scripts/generate_testbed_keys.py
> ```
> **Key Isolation Boundary:** `SK_client` remains locally stored in on-chip NVMC Flash and is never transmitted to the Edge Relay or Central Server; physical extraction of device-resident Flash memory is outside the considered threat model.

---

## 1. Host Software Verification (No External Hardware or Dataset Required)

### Prerequisites
- `g++ >= 9` or `clang++` (C++17)
- `Python 3.9+` with pinned packages (`pip install -r requirements.txt` — `numpy==2.1.1`, `requests==2.32.3`; `edge_relay/requirements.txt` and `central_server/requirements.txt` add optional hardware/RPC/Flask dependencies)
- `ProVerif 2.05` (`opam install proverif`)

### Commands
```bash
# Step 1: Formal verification (ProVerif 2.05)
chmod +x verify.sh && ./verify.sh

# Step 2: End-to-end protocol & numerical audit suite
python3 test_suite.py
```

**What `test_suite.py` establishes on the host workstation:**
- Compiles platform-independent `arduino_client/fl_client_core.cpp` + `crypto_secp256k1.cpp` (`-std=c++17 -O2 -Wall -Wextra -Werror`) into `tests/cpp_interop_harness`.
- Exercises 100 controlled `F1`–`F8` recovery, deferral, HMAC-rejection, replay-counter, and NVMC reboot paths through `FLClientNode` and POSIX file-backed `NVMCStorage`.
- Exercises the autonomous Edge Relay recovery loop (`EdgeRelayService.run_connected_session` / `poll_and_recover_pending`) over loopback BLE GATT + local JSON-RPC + local HTTP `Central Server` (`FedAvgVerificationService`).
- Reconciles Tables III–VII and Sections V-A/V-C calculations without claiming host execution constitutes physical MCU timing or VWW image accuracy.

---

## 2. Edge Relay Setup (`edge_relay/`)

```bash
cd edge_relay
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
```

Key fields in `edge_relay/config.json`:
- `client_wallet_address`: `0x77511Db54dA79a69A89bf185418D95b9e4190774` (matches `CLIENT_SECP256K1_SK`)
- `preshared_ks_hex`: 32-byte key matching `PRESHARED_KS`
- `poll_interval_s` / `confirm_timeout_s`: autonomous pending-tx polling period (`1.0 s`) and eviction timeout (`18.0 s`)
- `state_file`: persistent JSON store tracking monotonic counter `ctr` across gateway restarts

Run on a Bluetooth 5.0 Linux gateway (BlueZ):
```bash
sudo systemctl enable --now bluetooth
sudo usermod -aG bluetooth $USER
python3 relay.py
```

---

## 3. Central Server Setup (`central_server/`)

```bash
cd central_server
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
```

```bash
python3 server.py                    # Uses Flask if installed, otherwise stdlib ThreadingHTTPServer
python3 server.py --use-stdlib-http  # Zero-external-web-framework stdlib mode
```

---

## 4. Physical Arduino Hardware Setup (`arduino_client/`)

### Default Production Build (`USE_TFLM_CAMERA`)
By default, `arduino_client/arduino_ble_fl_client.ino` compiles the **real camera + TensorFlow Lite Micro hardware pipeline** (`#define USE_TFLM_CAMERA 1`). If `Camera.begin(...)` or `interpreter.Invoke()` fails in production mode, the round aborts cleanly rather than falling back to synthetic embeddings.

**Required Arduino Core & Libraries:**
1. Core: `Arduino Mbed OS Nano Boards` targeting `arduino:mbed_nano:nano33ble` (Nordic nRF52840, 256 KB SRAM, 1 MB Flash).
2. Libraries: `ArduinoBLE`, `Arduino_OV7675`, `TensorFlowLite`, and the external quantized backbone header `mobilenet_v1_025_96_int8.h` placed in `arduino_client/`.

```bash
arduino-cli compile --fqbn arduino:mbed_nano:nano33ble arduino_client/arduino_ble_fl_client.ino
arduino-cli upload -p /dev/ttyACM0 --fqbn arduino:mbed_nano:nano33ble arduino_client/arduino_ble_fl_client.ino
```

### Hardware-less Smoke-Test Build (`-DENABLE_SYNTHETIC_SMOKE_TEST`)
If testing BLE GATT framing and cryptography on a bare Nano 33 BLE board **without** attaching/using OV7675 + `mobilenet_v1_025_96_int8.h`, pass `-DENABLE_SYNTHETIC_SMOKE_TEST` explicitly:
```bash
arduino-cli compile --fqbn arduino:mbed_nano:nano33ble \
  --build-property "compiler.cpp.extra_flags=-DENABLE_SYNTHETIC_SMOKE_TEST" \
  arduino_client/arduino_ble_fl_client.ino
```
On boot, the firmware prints:
`WARNING: SYNTHETIC TEST MODE — This configuration does not reproduce paper experiments.`

### Memory & Payload Reconciliation (Tables III & IV)
- **SRAM Layout:** `tensor_arena` = `100.0 KB`, `FLClientNode` = `~63.4 KB` (`< 68.0 KB`), in-place chunked streaming over 240-B ATT notifications.
- **Transaction Size Clarification:** `SIGNED_TX_SIZE = 286` reserves the static buffer budget in `config.h` (corresponding to `13,198 B` in Table IV); the serialized 2-arg `anchorModelUpdate(uint256,bytes32)` call occupies **`175 B`** (`13,087 B` actual update payload).
- **Resync Payload (Eq. 1–2):** `72 B` (`W[20] || Ncand[8 LE] || ctr[8 LE] || R[4 LE] || HMAC-SHA-256(Ks, "RESY" || m[0..39])`).

---

## 5. External VWW / COCO Dataset & MobileNetV1 Reproduction

To comply with Microsoft COCO 2014 / Visual Wake Words licensing (`https://cocodataset.org/#termsofuse`), images are not bundled in this repository.

1. **Prepare COCO 2014 Visual Wake Words Subset (3,000 images: `2,400` train / `600` test):**
   - Extract COCO `train2014`/`val2014` images labeled binary `person` (`>= 1%` bounding-box area) vs `non_person`.
   - Organize as `<data-dir>/person/*.jpg` and `<data-dir>/non_person/*.jpg` (or `<data-dir>/manifest.csv` with `image_path,label` header).
2. **Prepare Quantized MobileNetV1 Backbone (`0.25`, `int8`, `96x96` grayscale):**
   - Export full-integer `int8` quantized `MobileNetV1(alpha=0.25)` feature extractor to `mobilenet_v1_025_96_int8.tflite` and generate the C header for on-device deployment via `xxd -i mobilenet_v1_025_96_int8.tflite > arduino_client/mobilenet_v1_025_96_int8.h` (rename symbol to `g_mobilenet_v1_025_96_int8_data`).
   - Preprocessing: bilinear resize to `96x96` grayscale (`L`), shift by `-128` to signed `int8` `[-128, 127]`.
3. **Run 5-Seed Evaluation (`M=5`, `seeds 0 1 2 3 4`, `Dirichlet(alpha)`):**
   ```bash
   python3 experiments/fl_training_eval.py \
     --data-dir /path/to/vww_3000 \
     --tflite-model /path/to/mobilenet_v1_025_96_int8.tflite \
     --seeds 0 1 2 3 4
   ```
   *(Passing `--synthetic` instead runs only a synthetic 256-d software smoke test and does **not** reproduce VWW accuracy.)*

---

## 6. Smart Contract Compilation (`smart_contract/`)

Compile `smart_contract/ModelProvenance.sol` (`pragma solidity ^0.8.20`) with `solc >= 0.8.20`, optionally run `slither .`, and inspect ABI selectors:
```bash
python3 smart_contract/deploy.py
```
- `anchorModelUpdate(uint256,bytes32)`: `0xf35287ad`
- `anchorMerkleRoot(uint256,bytes32,uint256)`: `0xf503264f`
