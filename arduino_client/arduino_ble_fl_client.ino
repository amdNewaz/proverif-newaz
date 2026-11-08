/**
 * ==============================================================================
 * Authenticated Transaction-State Recovery for Blockchain-Auditable FL
 * Target Platform: Arduino Nano 33 BLE Sense (Nordic nRF52840, 256 KB SRAM)
 * Reference Paper: IEEE Sensors Journal (2026)
 * ==============================================================================
 *
 * Static SRAM Budget Discipline (Table III: 194.5 KB Allocated / 61.5 KB Stack):
 * - tensor_arena: 100.0 KB (102,400 B)
 * - fl_node (DenseClassificationHead + TX/NVMC/Digest buffers): ~63.4 KB (< 68.0 KB)
 *   Uplink and global-model downlink stream in 240-byte BLE ATT chunks directly
 *   from/to fl_node.dense_head.weights to eliminate duplicate ~26 KB RAM copies.
 *
 * Build Modes:
 * - Production Default (Real Hardware Pipeline):
 *     Enables USE_TFLM_CAMERA (OV7675 QQVGA capture + TFLM MobileNetV1 backbone).
 *     Requires libraries: ArduinoBLE, Arduino_OV7675, TensorFlowLite, and the
 *     external quantized model header mobilenet_v1_025_96_int8.h.
 * - Synthetic Smoke-Test Mode (Hardware-less BLE/Crypto Testing ONLY):
 *     Compile with -DENABLE_SYNTHETIC_SMOKE_TEST. Prints an unmistakable boot
 *     warning and uses fixed deterministic embeddings; does NOT reproduce the
 *     paper's OV7675 / Visual Wake Words experiments.
 */

#ifndef ENABLE_SYNTHETIC_SMOKE_TEST
#define USE_TFLM_CAMERA 1
#endif

#include <Arduino.h>
#include <ArduinoBLE.h>
#include "config.h"
#include "fl_client_core.h"

#ifdef USE_TFLM_CAMERA
#include <Arduino_OV7675.h>
#include <TensorFlowLite.h>
#include "mobilenet_v1_025_96_int8.h" // External pre-trained TFLite flatbuffer
#include "tensorflow/lite/micro/all_ops_resolver.h"
#include "tensorflow/lite/micro/micro_interpreter.h"
#include "tensorflow/lite/schema/schema_generated.h"
#endif

// Static Memory Allocations (Table III: <= 194.5 KB Static SRAM)
static uint8_t tensor_arena[TFLM_TENSOR_ARENA_SIZE] __attribute__((aligned(16)));
static FLClientNode fl_node;
static uint8_t global_rx_hdr[36]; // [uint32_le round (4B)][Keccak-256 digest (32B)]
static size_t global_rx_offset = 0;

// BLE Services & Characteristics
BLEService flService(BLE_SERVICE_FL_UUID);
BLECharacteristic modelUpdateChar(BLE_CHAR_MODEL_UPDATE_UUID, BLENotify, BLE_ATT_CHUNK_BYTES);
BLECharacteristic resyncChar(BLE_CHAR_RESYNC_UUID, BLEWrite, RESYNC_PAYLOAD_SIZE);
BLECharacteristic globalModelChar(BLE_CHAR_GLOBAL_MODEL_UUID, BLEWrite, BLE_ATT_CHUNK_BYTES);

static bool acquire_feature_embedding(int8_t features_out[DenseClassificationHead::EMB_DIM]) {
#ifdef USE_TFLM_CAMERA
    // Capture QQVGA (160x120 = 19,200 B) into upper scratch slice of tensor_arena before TFLM Invoke
    uint8_t *cam_buf = tensor_arena + TFLM_TENSOR_ARENA_SIZE - (160U * 120U);
    Camera.readFrame(cam_buf);

    static tflite::AllOpsResolver resolver;
    static const tflite::Model *tflm_model = tflite::GetModel(g_mobilenet_v1_025_96_int8_data);
    static tflite::MicroInterpreter interpreter(tflm_model, resolver, tensor_arena, TFLM_TENSOR_ARENA_SIZE);
    static bool tensors_allocated = false;
    if (!tensors_allocated) {
        if (interpreter.AllocateTensors() != kTfLiteOk) {
            Serial.println(F("[-] TFLM AllocateTensors failed; aborting round."));
            return false;
        }
        tensors_allocated = true;
    }

    TfLiteTensor *input = interpreter.input(0);
    for (int y = 0; y < 96; ++y) {
        for (int x = 0; x < 96; ++x) {
            int sy = (y * 120) / 96;
            int sx = (x * 160) / 96;
            int32_t q = (int32_t)cam_buf[sy * 160 + sx] - 128;
            input->data.int8[y * 96 + x] = (int8_t)q;
        }
    }
    // Raw cam_buf pixels are immediately discarded as TFLM overwrites arena activations
    if (interpreter.Invoke() != kTfLiteOk) {
        Serial.println(F("[-] TFLM Invoke failed; aborting round (no synthetic fallback)."));
        return false;
    }
    TfLiteTensor *output = interpreter.output(0);
    size_t n_copy = (size_t)output->bytes;
    if (n_copy > DenseClassificationHead::EMB_DIM) n_copy = DenseClassificationHead::EMB_DIM;
    memcpy(features_out, output->data.int8, n_copy);
    if (n_copy < DenseClassificationHead::EMB_DIM) {
        memset(features_out + n_copy, 0, DenseClassificationHead::EMB_DIM - n_copy);
    }
    return true;
#else
    (void)tensor_arena;
    for (size_t i = 0; i < DenseClassificationHead::EMB_DIM; ++i) {
        features_out[i] = (int8_t)((i & 1) ? 24 : -16);
    }
    return true;
#endif
}

static size_t stream_ble_segment(const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        size_t chunk = len - sent;
        if (chunk > BLE_ATT_CHUNK_BYTES) chunk = BLE_ATT_CHUNK_BYTES;
        modelUpdateChar.writeValue(buf + sent, chunk);
        sent += chunk;
        BLE.poll();
    }
    return sent;
}

static size_t stream_ble_uplink_in_place(const FLClientNode &node) {
    uint8_t hdr[8];
    hdr[0] = (uint8_t)(DENSE_WEIGHTS_SIZE & 0xFFU);
    hdr[1] = (uint8_t)((DENSE_WEIGHTS_SIZE >> 8) & 0xFFU);
    hdr[2] = (uint8_t)(node.signed_tx_len & 0xFFU);
    hdr[3] = (uint8_t)((node.signed_tx_len >> 8) & 0xFFU);
    hdr[4] = (uint8_t)(node.current_fl_round & 0xFFU);
    hdr[5] = (uint8_t)((node.current_fl_round >> 8) & 0xFFU);
    hdr[6] = (uint8_t)((node.current_fl_round >> 16) & 0xFFU);
    hdr[7] = (uint8_t)((node.current_fl_round >> 24) & 0xFFU);

    size_t total = 0;
    total += stream_ble_segment(hdr, sizeof(hdr));
    total += stream_ble_segment((const uint8_t *)node.dense_head.weights, DENSE_WEIGHTS_SIZE);
    total += stream_ble_segment(node.signed_tx_buffer, node.signed_tx_len);
    return total;
}

static void handle_global_model_chunk(const uint8_t *chunk, size_t clen) {
    const size_t total_expected = sizeof(global_rx_hdr) + DENSE_WEIGHTS_SIZE;
    if (global_rx_offset + clen > total_expected) {
        global_rx_offset = 0;
        fl_node.dense_head.restore_bytes_from_shadow();
        return;
    }

    size_t pos = 0;
    if (global_rx_offset < sizeof(global_rx_hdr)) {
        size_t hcopy = sizeof(global_rx_hdr) - global_rx_offset;
        if (hcopy > clen) hcopy = clen;
        memcpy(global_rx_hdr + global_rx_offset, chunk, hcopy);
        global_rx_offset += hcopy;
        pos += hcopy;
    }
    if (pos < clen) {
        size_t w_off = global_rx_offset - sizeof(global_rx_hdr);
        size_t wcopy = clen - pos;
        memcpy((uint8_t *)fl_node.dense_head.weights + w_off, chunk + pos, wcopy);
        global_rx_offset += wcopy;
    }

    if (global_rx_offset == total_expected) {
        uint32_t srv_round = ((uint32_t)global_rx_hdr[0]) |
                             ((uint32_t)global_rx_hdr[1] << 8) |
                             ((uint32_t)global_rx_hdr[2] << 16) |
                             ((uint32_t)global_rx_hdr[3] << 24);
        bool ok = fl_node.verify_staged_global_model(global_rx_hdr + 4, srv_round);
        Serial.println(ok ? F("[+] H(M_global) verified; global weights committed.")
                          : F("[-] H(M_global) mismatch! Reverted to prior weights."));
        global_rx_offset = 0;
    }
}

void setup() {
    Serial.begin(115200);
    Serial.println(F("[*] Booting Arduino Nano 33 BLE Sense FL Endpoint..."));

#ifdef ENABLE_SYNTHETIC_SMOKE_TEST
    Serial.println(F("WARNING: SYNTHETIC TEST MODE"));
    Serial.println(F("This configuration does not reproduce paper experiments."));
#else
    Serial.println(F("[*] Production Camera + TFLM Hardware Pipeline Enabled (USE_TFLM_CAMERA)."));
#endif

    if (!fl_node.init()) {
        Serial.println(F("[-] Client key/address derivation check failed!"));
        while (1);
    }

#ifdef USE_TFLM_CAMERA
    if (!Camera.begin(QQVGA, GRAYSCALE, 1)) {
        Serial.println(F("[-] Failed to initialize OV7675 camera! Halting hardware mode."));
        while (1);
    }
#endif

    Serial.print(F("[+] NVMC Persistent Nonce: "));
    Serial.println(fl_node.nvmc_store.get_nonce());
    Serial.print(F("[+] Monotonic Freshness Counter: "));
    Serial.println((uint32_t)fl_node.nvmc_store.get_counter());

    if (!BLE.begin()) {
        Serial.println(F("[-] Starting BLE module failed!"));
        while (1);
    }

    BLE.setLocalName("BLE-FL-Client-1");
    BLE.setAdvertisedService(flService);
    flService.addCharacteristic(modelUpdateChar);
    flService.addCharacteristic(resyncChar);
    flService.addCharacteristic(globalModelChar);
    BLE.addService(flService);
    BLE.advertise();
    Serial.println(F("[+] BLE Peripheral advertising... Waiting for Edge Relay."));
}

void loop() {
    BLEDevice central = BLE.central();
    if (!central) return;

    Serial.print(F("[+] Connected to Edge Relay: "));
    Serial.println(central.address());

    while (central.connected()) {
        if (resyncChar.written()) {
            ResyncResult res = fl_node.handle_resync_payload(resyncChar.value(), resyncChar.valueLength());
            if (res == ResyncResult::ACCEPTED_ADVANCE_NONCE || res == ResyncResult::ACCEPTED_REUSE_NONCE) {
                Serial.print(F("[+] Resync ACCEPTED -> Local Nonce: "));
                Serial.println(fl_node.nvmc_store.get_nonce());
            } else {
                Serial.println(F("[-] Resync REJECTED; state unchanged."));
            }
        }

        if (globalModelChar.written()) {
            handle_global_model_chunk(globalModelChar.value(), globalModelChar.valueLength());
        }

        if (!fl_node.pending_tx_hold && !fl_node.tx_awaiting_resolution) {
            unsigned long t0 = millis();
            int8_t emb[DenseClassificationHead::EMB_DIM];
            if (acquire_feature_embedding(emb)) {
                if (fl_node.execute_fl_round_in_place(emb, 1)) {
                    size_t total_sent = stream_ble_uplink_in_place(fl_node);
                    unsigned long elapsed = millis() - t0;
                    Serial.print(F("[+] FL Round Executed & Streamed ("));
                    Serial.print(total_sent);
                    Serial.print(F(" B) in "));
                    Serial.print(elapsed);
                    Serial.println(F(" ms."));
                }
            }
        }
        BLE.poll();
    }
    global_rx_offset = 0;
    Serial.println(F("[-] Disconnected from Edge Relay."));
}
