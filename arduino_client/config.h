#ifndef CONFIG_H
#define CONFIG_H

#include <stdint.h>

// ==============================================================================
// Hardware and Memory Configuration (Arduino Nano 33 BLE Sense - nRF52840)
// Paper Reference: Table II & Table III
// - SRAM: 256 KB (262,144 B), Flash: 1,024 KB (1,048,576 B)
// - TFLM Arena: 100.0 KB (39.1%)
// - Model Parameters & Buffers: 68.0 KB (26.6%)
// - BLE & Crypto Stacks: 26.5 KB (10.4%)
// - Linker-Reported Unreserved SRAM: 61.5 KB (24.0%)
// ==============================================================================

#define TFLM_TENSOR_ARENA_SIZE   (100 * 1024)
#define DENSE_WEIGHTS_SIZE       12912        // Trainable dense classification head bytes
#define SIGNED_TX_SIZE           286          // Max static raw Ethereum tx buffer budget (Table IV)
                                              // Actual 2-arg anchorModelUpdate EIP-155 RLP len is ~175 B
#define TOTAL_BLE_PAYLOAD_SIZE   (DENSE_WEIGHTS_SIZE + SIGNED_TX_SIZE) // 13,198 B budget
#define BLE_ATT_CHUNK_BYTES      240          // Safe BLE 5.0 notification chunk (<= 244 B ATT payload)

// Training Hyperparameters (Section IV-B)
#define FL_LOCAL_EPOCHS          20
#define FL_BATCH_SIZE            1
#define FL_LEARNING_RATE         0.001f

// Nonce Recovery Configuration (Section III-C, Equations 1-3)
static const uint8_t DOMAIN_SEPARATOR_RESYNC[4] = {'R', 'E', 'S', 'Y'}; // Fixed domain separator D
#define RESYNC_PAYLOAD_SIZE      72           // W(20) + Ncand(8) + ctr(8) + R(4) + tau(32) = 72 B
#define SEPOLIA_CHAIN_ID         11155111UL

// BLE Service and Characteristic UUIDs
#define BLE_SERVICE_FL_UUID           "19B10000-E8F2-537E-4F6C-D104768A1214"
#define BLE_CHAR_MODEL_UPDATE_UUID    "19B10001-E8F2-537E-4F6C-D104768A1214"
#define BLE_CHAR_RESYNC_UUID          "19B10002-E8F2-537E-4F6C-D104768A1214"
#define BLE_CHAR_GLOBAL_MODEL_UUID    "19B10003-E8F2-537E-4F6C-D104768A1214"

// ------------------------------------------------------------------------------
// DEVELOPMENT / TESTBED PROTOTYPE KEYS ONLY (DO NOT USE IN PRODUCTION!)
// Provision unique keys per device via scripts/generate_testbed_keys.py prior
// to deployment. nRF52840 stores keys in on-chip NVMC/Flash (software
// isolation, no discrete ATECC608A / hardware TPM).
// ------------------------------------------------------------------------------
static const uint8_t PRESHARED_KS[32] = {
    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
    0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
    0x76, 0x2e, 0x71, 0x60, 0xf3, 0x8b, 0x4d, 0xa5,
    0x6a, 0x78, 0x4d, 0x90, 0x45, 0x19, 0x0c, 0xfe
};

static const uint8_t CLIENT_SECP256K1_SK[32] = {
    0x4f, 0x3c, 0x5d, 0xae, 0x12, 0x34, 0x56, 0x78,
    0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44,
    0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
    0xdd, 0xee, 0xff, 0x00, 0x12, 0x34, 0x56, 0x78
};

// Ethereum address derived directly from CLIENT_SECP256K1_SK:
// 0x77511Db54dA79a69A89bf185418D95b9e4190774
static const uint8_t CLIENT_WALLET_ADDR[20] = {
    0x77, 0x51, 0x1D, 0xB5, 0x4D, 0xA7, 0x9A, 0x69,
    0xA8, 0x9B, 0xF1, 0x85, 0x41, 0x8D, 0x95, 0xB9,
    0xE4, 0x19, 0x07, 0x74
};

// Deployed / local ModelProvenance.sol address matching central_server/config.json:
// 0x5FbDB2315678afecb367f032d93F642f64180aa3
static const uint8_t CONTRACT_PROVENANCE_ADDR[20] = {
    0x5F, 0xBD, 0xB2, 0x31, 0x56, 0x78, 0xAF, 0xEC,
    0xB3, 0x67, 0xF0, 0x32, 0xD9, 0x3F, 0x64, 0x2F,
    0x64, 0x18, 0x0A, 0xA3
};

#endif // CONFIG_H
