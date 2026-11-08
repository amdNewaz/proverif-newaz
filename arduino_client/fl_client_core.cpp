#include "fl_client_core.h"
#include <string.h>

static uint32_t read_u32_le(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t read_u64_le(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v |= ((uint64_t)p[i]) << (8 * i);
    }
    return v;
}

static void write_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void write_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

FLClientNode::FLClientNode()
    : signed_tx_len(0), current_fl_round(1), pending_tx_hold(false), tx_awaiting_resolution(false) {
    memset(model_digest, 0, sizeof(model_digest));
    memset(signed_tx_buffer, 0, sizeof(signed_tx_buffer));
}

bool FLClientNode::init(const char *nvm_backing_path, bool force_clean) {
    uint8_t derived[20];
    if (!derive_eth_address(CLIENT_SECP256K1_SK, derived)) {
        return false;
    }
    if (!ct_memcmp(derived, CLIENT_WALLET_ADDR, 20)) {
        return false;
    }

    nvmc_store.init(nvm_backing_path, force_clean);
    current_fl_round = nvmc_store.get_round();
    tx_awaiting_resolution = nvmc_store.is_pending();
    pending_tx_hold = tx_awaiting_resolution;
    return true;
}

bool FLClientNode::verify_staged_global_model(const uint8_t expected_digest[32], uint32_t new_round) {
    if (!expected_digest) {
        dense_head.restore_bytes_from_shadow();
        return false;
    }
    uint8_t computed[32];
    keccak256((const uint8_t *)dense_head.weights, DENSE_WEIGHTS_SIZE, computed);
    if (!ct_memcmp(computed, expected_digest, 32)) {
        dense_head.restore_bytes_from_shadow();
        return false;
    }
    dense_head.commit_loaded_weights();
    if (new_round >= current_fl_round && !tx_awaiting_resolution) {
        if (new_round != current_fl_round) {
            current_fl_round = new_round;
            nvmc_store.update_round(current_fl_round);
        }
    }
    return true;
}

bool FLClientNode::receive_global_model(
    const uint8_t *weights_buf,
    size_t len,
    const uint8_t expected_digest[32],
    uint32_t new_round
) {
    if (!weights_buf || !expected_digest || len != DENSE_WEIGHTS_SIZE) {
        return false;
    }
    uint8_t computed[32];
    keccak256(weights_buf, len, computed);
    if (!ct_memcmp(computed, expected_digest, 32)) {
        return false;
    }
    dense_head.load_global_model(weights_buf, len);
    if (new_round >= current_fl_round && !tx_awaiting_resolution) {
        if (new_round != current_fl_round) {
            current_fl_round = new_round;
            nvmc_store.update_round(current_fl_round);
        }
    }
    return true;
}

ResyncResult FLClientNode::handle_resync_payload(const uint8_t *payload, size_t len) {
    if (!payload || len < RESYNC_PAYLOAD_SIZE) {
        return ResyncResult::REJECTED_SHORT;
    }

    const uint8_t *w_recv = payload;
    uint64_t n_cand = read_u64_le(payload + 20);
    uint64_t ctr_recv = read_u64_le(payload + 28);
    uint32_t r_recv = read_u32_le(payload + 36);
    const uint8_t *tau_recv = payload + 40;

    // 1. Wallet identity check (Fig. 2 Box 6)
    if (!ct_memcmp(w_recv, CLIENT_WALLET_ADDR, 20)) {
        return ResyncResult::REJECTED_WALLET;
    }

    // 2. Round index check (R == R_current)
    if (r_recv != current_fl_round) {
        return ResyncResult::REJECTED_ROUND;
    }

    // 3. Monotonic freshness counter check BEFORE HMAC (F6 fast reject)
    if (ctr_recv <= nvmc_store.get_counter()) {
        return ResyncResult::REJECTED_REPLAY_CTR;
    }

    // 4. Reconstruct m_resync = D || enc20(W) || enc8(Ncand) || enc8(ctr) || enc4(R)
    uint8_t m_resync[44];
    memcpy(m_resync, DOMAIN_SEPARATOR_RESYNC, 4);
    memcpy(m_resync + 4, payload, 40);

    // 5. Compute and constant-time verify HMAC-SHA-256 tag (Fig. 2 Box 7)
    uint8_t tau_expected[32];
    hmac_sha256(PRESHARED_KS, 32, m_resync, sizeof(m_resync), tau_expected);
    if (!ct_memcmp(tau_recv, tau_expected, 32)) {
        return ResyncResult::REJECTED_HMAC;
    }

    // 6. Bounded candidate nonce validation (Equation 3): Ncand in {N_tx, N_tx + 1}
    uint64_t n_tx = (uint64_t)nvmc_store.get_nonce();
    if (n_cand != n_tx && n_cand != (n_tx + 1ULL)) {
        return ResyncResult::REJECTED_OUT_OF_BOUNDS;
    }

    // 7. Commit to NVMC Flash (updating BOTH nonce and freshness counter, unlocking state)
    nvmc_store.commit_resync((uint32_t)n_cand, ctr_recv, current_fl_round, false);
    pending_tx_hold = false;
    tx_awaiting_resolution = false;

    return (n_cand == n_tx + 1ULL) ? ResyncResult::ACCEPTED_ADVANCE_NONCE : ResyncResult::ACCEPTED_REUSE_NONCE;
}

void FLClientNode::enter_pending_hold() {
    pending_tx_hold = true;
    tx_awaiting_resolution = true;
}

void FLClientNode::acknowledge_normal_confirmation() {
    uint32_t confirmed = nvmc_store.get_nonce();
    current_fl_round++;
    nvmc_store.commit_normal_confirm(confirmed, current_fl_round);
    pending_tx_hold = false;
    tx_awaiting_resolution = false;
}

bool FLClientNode::execute_fl_round_in_place(const int8_t *features, int label) {
    if (!features) return false;
    if (pending_tx_hold || tx_awaiting_resolution) {
        // Enforce single-outstanding-transaction lock (Table I & Section III-B)
        return false;
    }

    // 1. On-device dense head SGD update (E=20, eta=0.001)
    dense_head.train_sgd(features, label, FL_LOCAL_EPOCHS);

    // 2. Compute Keccak-256 digest over updated dense weights (12,912 bytes)
    keccak256((const uint8_t *)dense_head.weights, DENSE_WEIGHTS_SIZE, model_digest);

    // 3. ABI-encode anchorModelUpdate(current_fl_round, model_digest) & sign EIP-155 tx
    uint8_t calldata[68];
    abi_encode_anchor_model_update(current_fl_round, model_digest, calldata);

    uint32_t tx_nonce = nvmc_store.get_nonce();
    signed_tx_len = 0;
    if (!sign_ethereum_tx(
            CLIENT_SECP256K1_SK,
            tx_nonce,
            10000000000ULL, // 10 gwei
            50000ULL,       // gas limit
            CONTRACT_PROVENANCE_ADDR,
            0ULL,
            calldata,
            sizeof(calldata),
            SEPOLIA_CHAIN_ID,
            signed_tx_buffer,
            &signed_tx_len,
            sizeof(signed_tx_buffer))) {
        return false;
    }

    // 4. Persist pending-tx state (retains N_tx until confirmed/recovered, keeps ctr_prev untouched)
    nvmc_store.mark_tx_signed(tx_nonce, current_fl_round);
    tx_awaiting_resolution = true;
    return true;
}

bool FLClientNode::execute_fl_round(
    const int8_t *features,
    int label,
    uint8_t *frame_out,
    size_t *frame_len,
    size_t frame_cap
) {
    if (!frame_out || !frame_len) return false;
    if (!execute_fl_round_in_place(features, label)) return false;

    // 5. Pack BLE uplink frame header (8B) + dense weights (12912B) + raw EIP-155 tx
    size_t needed = 8U + DENSE_WEIGHTS_SIZE + signed_tx_len;
    if (frame_cap < needed) return false;

    write_u16_le(frame_out, (uint16_t)DENSE_WEIGHTS_SIZE);
    write_u16_le(frame_out + 2, (uint16_t)signed_tx_len);
    write_u32_le(frame_out + 4, current_fl_round);
    memcpy(frame_out + 8, dense_head.weights, DENSE_WEIGHTS_SIZE);
    memcpy(frame_out + 8 + DENSE_WEIGHTS_SIZE, signed_tx_buffer, signed_tx_len);
    *frame_len = needed;
    return true;
}
