#ifndef FL_CLIENT_CORE_H
#define FL_CLIENT_CORE_H

#include "config.h"
#include "crypto_secp256k1.h"
#include "nvmc_storage.h"
#include "model_dense_head.h"
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

enum class ResyncResult {
    ACCEPTED_ADVANCE_NONCE = 0, // Ncand == N_tx + 1 (confirmed) -> advance and unlock
    ACCEPTED_REUSE_NONCE   = 1, // Ncand == N_tx (rejected/lost) -> retain N_tx and unlock
    REJECTED_SHORT         = 2,
    REJECTED_WALLET        = 3,
    REJECTED_ROUND         = 4,
    REJECTED_REPLAY_CTR    = 5,
    REJECTED_HMAC          = 6,
    REJECTED_OUT_OF_BOUNDS = 7
};

class FLClientNode {
public:
    DenseClassificationHead dense_head;
    NVMCStorage nvmc_store;

    uint8_t model_digest[32];
    uint8_t signed_tx_buffer[SIGNED_TX_SIZE];
    size_t signed_tx_len;
    uint32_t current_fl_round;
    bool pending_tx_hold;
    bool tx_awaiting_resolution;

    FLClientNode();

    bool init(const char *nvm_backing_path = nullptr, bool force_clean = false);

    bool receive_global_model(
        const uint8_t *weights_buf,
        size_t len,
        const uint8_t expected_digest[32],
        uint32_t new_round = 0
    );

    /**
     * @brief Verifies streaming downlink weights already written in dense_head.weights.
     * Restores previous weights from float shadows if H(M_global) verification fails.
     */
    bool verify_staged_global_model(const uint8_t expected_digest[32], uint32_t new_round = 0);

    ResyncResult handle_resync_payload(const uint8_t *payload, size_t len);

    /**
     * @brief F4 safe-hold signal when relay observes N_pending != N_confirmed.
     * Client retains N_tx and defers new transaction signing until resolved.
     */
    void enter_pending_hold();

    /**
     * @brief Normal confirmed ack between rounds (updates N_tx without changing ctr_prev).
     */
    void acknowledge_normal_confirmation();

    bool execute_fl_round_in_place(const int8_t *features, int label);

    /**
     * @brief Executes local training (SGD), Keccak-256 digest, EIP-155 signing,
     * and constructs the BLE uplink frame:
     *   [uint16_le weights_len][uint16_le tx_len][uint32_le round][weights][signed_tx]
     */
    bool execute_fl_round(
        const int8_t *features,
        int label,
        uint8_t *frame_out,
        size_t *frame_len,
        size_t frame_cap
    );
};

#endif // FL_CLIENT_CORE_H
