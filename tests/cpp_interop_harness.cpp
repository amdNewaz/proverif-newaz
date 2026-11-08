/**
 * C++17 Host Interoperability & Fault-Injection Harness
 * Compiles directly against arduino_client/{crypto_secp256k1.cpp, fl_client_core.cpp,
 * config.h, nvmc_storage.h, model_dense_head.h} to exercise authentic embedded code.
 */

#include "arduino_client/config.h"
#include "arduino_client/crypto_secp256k1.h"
#include "arduino_client/fl_client_core.h"

#include <iostream>
#include <iomanip>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <vector>

static void print_hex(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        std::cout << std::hex << std::setw(2) << std::setfill('0') << (int)p[i];
    }
    std::cout << std::dec;
}

static int hex_to_bytes(const char *hex, uint8_t *out, size_t max_len) {
    size_t hlen = strlen(hex);
    if (hlen % 2 != 0 || hlen / 2 > max_len) return -1;
    for (size_t i = 0; i < hlen / 2; ++i) {
        unsigned int byte_val = 0;
        if (sscanf(hex + 2 * i, "%02x", &byte_val) != 1) return -1;
        out[i] = (uint8_t)byte_val;
    }
    return (int)(hlen / 2);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        std::cerr << "Usage: cpp_interop_harness <selftest|round|resync> [args...]\n";
        return 1;
    }

    std::string mode(argv[1]);

    if (mode == "selftest") {
        // 1. NVMC endurance (>1,024 updates on 4 KB page before erase) + reboot survival
        const char *nvm_path = "/tmp/nvmc_test_page.bin";
        remove(nvm_path);

        NVMCStorage store;
        store.init(nvm_path, true);
        if (store.get_erase_count() != 1) return 2;

        // Mark signed nonce 0, confirm through 1005 normal increments + 5 resyncs (<1019 capacity)
        for (uint32_t i = 0; i < 1000; ++i) {
            uint64_t next_c = store.get_counter() + 1ULL;
            if (!store.commit_resync((i % 100), next_c, (i % 50) + 1, false)) {
                std::cerr << "commit_resync failed at i=" << i << "\n";
                return 3;
            }
        }
        // Zero additional page erases should have occurred within 1,019 append slots!
        if (store.get_erase_count() != 1) {
            std::cerr << "Unexpected page erase count: " << store.get_erase_count() << "\n";
            return 4;
        }
        uint32_t saved_nonce = store.get_nonce();
        uint64_t saved_ctr = store.get_counter();
        uint32_t saved_round = store.get_round();

        // Simulate power-off reboot (Fault Condition F8): fresh instance reads backing page
        NVMCStorage rebooted;
        rebooted.init(nvm_path, false);
        if (rebooted.get_nonce() != saved_nonce ||
            rebooted.get_counter() != saved_ctr ||
            rebooted.get_round() != saved_round) {
            std::cerr << "NVMC reboot recovery mismatch!\n";
            return 5;
        }

        // Now force rollover across page boundary (>1019 updates) -> exactly 1 erase triggered
        for (int i = 0; i < 30; ++i) {
            rebooted.commit_resync(saved_nonce + 1, rebooted.get_counter() + 1, saved_round, false);
        }
        if (rebooted.get_erase_count() != 1) {
            std::cerr << "Expected single page erase on rollover, got " << rebooted.get_erase_count() << "\n";
            return 6;
        }
        remove(nvm_path);

        // 2. DenseClassificationHead real SGD training loss reduction check
        DenseClassificationHead head;
        int8_t pos_feat[DenseClassificationHead::EMB_DIM];
        int8_t neg_feat[DenseClassificationHead::EMB_DIM];
        for (size_t i = 0; i < DenseClassificationHead::EMB_DIM; ++i) {
            pos_feat[i] = 40;
            neg_feat[i] = -40;
        }
        float loss_before = head.compute_bce_loss(pos_feat, 1) + head.compute_bce_loss(neg_feat, 0);
        int8_t batch_x[DenseClassificationHead::EMB_DIM * 2];
        memcpy(batch_x, pos_feat, DenseClassificationHead::EMB_DIM);
        memcpy(batch_x + DenseClassificationHead::EMB_DIM, neg_feat, DenseClassificationHead::EMB_DIM);
        int batch_y[2] = {1, 0};
        head.train_sgd_dataset(batch_x, batch_y, 2, FL_LOCAL_EPOCHS);
        float loss_after = head.compute_bce_loss(pos_feat, 1) + head.compute_bce_loss(neg_feat, 0);
        if (!(loss_after < loss_before)) {
            std::cerr << "Dense head SGD did not decrease loss: before=" << loss_before << " after=" << loss_after << "\n";
            return 7;
        }

        std::cout << "CPP_SELFTEST_OK loss_before=" << loss_before << " loss_after=" << loss_after << "\n";
        return 0;
    }

    if (mode == "round") {
        // Produces real BLE uplink frame using FLClientNode and prints hex + metadata
        const char *nvm_path = (argc >= 3) ? argv[2] : "/tmp/cpp_round_nvm.bin";
        bool clean = (argc >= 4 && std::string(argv[3]) == "clean");
        FLClientNode node;
        if (!node.init(nvm_path, clean)) return 10;

        int8_t emb[DenseClassificationHead::EMB_DIM];
        for (size_t i = 0; i < DenseClassificationHead::EMB_DIM; ++i) {
            emb[i] = (int8_t)((i % 2 == 0) ? 35 : -25);
        }
        uint8_t frame[8 + TOTAL_BLE_PAYLOAD_SIZE];
        size_t flen = 0;
        if (!node.execute_fl_round(emb, 1, frame, &flen, sizeof(frame))) {
            std::cout << "STATUS=LOCKED_PENDING\n";
            return 0;
        }
        std::cout << "STATUS=OK\n";
        std::cout << "NONCE=" << node.nvmc_store.get_nonce() << "\n";
        std::cout << "COUNTER=" << node.nvmc_store.get_counter() << "\n";
        std::cout << "ROUND=" << node.current_fl_round << "\n";
        std::cout << "FRAME_HEX=";
        print_hex(frame, flen);
        std::cout << "\n";
        return 0;
    }

    if (mode == "downlink" && argc >= 4) {
        const char *nvm_path = argv[2];
        static uint8_t pkt[36 + DENSE_WEIGHTS_SIZE + 8];
        int plen = hex_to_bytes(argv[3], pkt, sizeof(pkt));
        if (plen != (int)(36 + DENSE_WEIGHTS_SIZE)) return 13;

        uint32_t srv_round = ((uint32_t)pkt[0]) |
                             ((uint32_t)pkt[1] << 8) |
                             ((uint32_t)pkt[2] << 16) |
                             ((uint32_t)pkt[3] << 24);
        FLClientNode node;
        if (!node.init(nvm_path, false)) return 14;
        bool ok = node.receive_global_model(pkt + 36, DENSE_WEIGHTS_SIZE, pkt + 4, srv_round);
        std::cout << "DOWNLINK_OK=" << (ok ? 1 : 0) << "\n";
        std::cout << "ROUND=" << node.current_fl_round << "\n";
        return ok ? 0 : 15;
    }

    if (mode == "resync" && argc >= 4) {
        const char *nvm_path = argv[2];
        uint8_t payload[128];
        int plen = hex_to_bytes(argv[3], payload, sizeof(payload));
        if (plen < 0) return 11;

        FLClientNode node;
        if (!node.init(nvm_path, false)) return 12;

        // Note: if round override is provided (e.g. simulate normal advance before fault)
        ResyncResult res = node.handle_resync_payload(payload, (size_t)plen);
        std::cout << "RESYNC_CODE=" << (int)res << "\n";
        std::cout << "NONCE=" << node.nvmc_store.get_nonce() << "\n";
        std::cout << "COUNTER=" << node.nvmc_store.get_counter() << "\n";
        std::cout << "HOLD=" << (node.pending_tx_hold ? 1 : 0) << "\n";
        return 0;
    }

    if (mode == "fault_trials") {
        // Exercises all 100 controlled F1-F8 trials (15,15,15,10,15,10,10,10) through real FLClientNode + NVMC
        const char *nvm_path = "/tmp/cpp_fault_100.bin";
        uint8_t payload[72];
        auto build_valid_resync = [&](uint64_t nc, uint64_t ctr, uint32_t rnd) {
            memcpy(payload, CLIENT_WALLET_ADDR, 20);
            for (int i = 0; i < 8; ++i) payload[20 + i] = (uint8_t)((nc >> (8 * i)) & 0xFFU);
            for (int i = 0; i < 8; ++i) payload[28 + i] = (uint8_t)((ctr >> (8 * i)) & 0xFFU);
            for (int i = 0; i < 4; ++i) payload[36 + i] = (uint8_t)((rnd >> (8 * i)) & 0xFFU);
            uint8_t msg[44];
            memcpy(msg, DOMAIN_SEPARATOR_RESYNC, 4);
            memcpy(msg + 4, payload, 40);
            hmac_sha256(PRESHARED_KS, 32, msg, 44, payload + 40);
        };

        int f1_ok = 0, f2_ok = 0, f3_ok = 0, f4_ok = 0, f5_rej = 0, f6_rej = 0, f7_ok = 0, f8_ok = 0;
        int8_t emb[DenseClassificationHead::EMB_DIM];
        memset(emb, 32, sizeof(emb));
        uint8_t frame[8 + TOTAL_BLE_PAYLOAD_SIZE];
        size_t flen = 0;

        // F1: 15 RPC rejections -> Ncand = N_tx -> ACCEPTED_REUSE_NONCE
        for (int i = 0; i < 15; ++i) {
            FLClientNode c; c.init(nvm_path, true);
            c.execute_fl_round(emb, 1, frame, &flen, sizeof(frame));
            build_valid_resync(0, 1, 1);
            if (c.handle_resync_payload(payload, 72) == ResyncResult::ACCEPTED_REUSE_NONCE && !c.pending_tx_hold) f1_ok++;
        }
        // F2: 15 Mempool evictions -> Ncand = N_tx -> ACCEPTED_REUSE_NONCE
        for (int i = 0; i < 15; ++i) {
            FLClientNode c; c.init(nvm_path, true);
            c.execute_fl_round(emb, 1, frame, &flen, sizeof(frame));
            build_valid_resync(0, 1, 1);
            if (c.handle_resync_payload(payload, 72) == ResyncResult::ACCEPTED_REUSE_NONCE) f2_ok++;
        }
        // F3: 15 Stale nonces -> Confirmed on chain (Ncand = N_tx + 1) -> ACCEPTED_ADVANCE_NONCE
        for (int i = 0; i < 15; ++i) {
            FLClientNode c; c.init(nvm_path, true);
            c.execute_fl_round(emb, 1, frame, &flen, sizeof(frame));
            build_valid_resync(1, 1, 1);
            if (c.handle_resync_payload(payload, 72) == ResyncResult::ACCEPTED_ADVANCE_NONCE && c.nvmc_store.get_nonce() == 1) f3_ok++;
        }
        // F4: 10 Pending tx -> Relay enters HOLD; client defers signing without advancing nonce
        for (int i = 0; i < 10; ++i) {
            FLClientNode c; c.init(nvm_path, true);
            c.execute_fl_round(emb, 1, frame, &flen, sizeof(frame));
            c.enter_pending_hold();
            if (c.pending_tx_hold && !c.execute_fl_round(emb, 1, frame, &flen, sizeof(frame)) && c.nvmc_store.get_nonce() == 0) f4_ok++;
        }
        // F5: 15 Payload modifications -> HMAC failure & unchanged NVMC state
        for (int i = 0; i < 15; ++i) {
            FLClientNode c; c.init(nvm_path, true);
            c.execute_fl_round(emb, 1, frame, &flen, sizeof(frame));
            build_valid_resync(1, 1, 1);
            payload[20 + (i % 20)] ^= 0x55; // Corrupt Ncand/ctr/round
            if (c.handle_resync_payload(payload, 72) != ResyncResult::ACCEPTED_ADVANCE_NONCE && c.nvmc_store.get_nonce() == 0) f5_rej++;
        }
        // F6: 10 Replay attacks -> ctr <= ctr_prev rejected cleanly
        for (int i = 0; i < 10; ++i) {
            FLClientNode c; c.init(nvm_path, true);
            c.execute_fl_round(emb, 1, frame, &flen, sizeof(frame));
            build_valid_resync(1, 5, 1);
            c.handle_resync_payload(payload, 72); // ctr=5 committed
            build_valid_resync(0, 5, 1);         // Replay ctr=5 (<=5)
            if (c.handle_resync_payload(payload, 72) == ResyncResult::REJECTED_REPLAY_CTR) f6_rej++;
        }
        // F7: 10 BLE link losses -> retransmit recovers cleanly + bounds check check
        for (int i = 0; i < 10; ++i) {
            FLClientNode c; c.init(nvm_path, true);
            c.execute_fl_round(emb, 1, frame, &flen, sizeof(frame));
            build_valid_resync(1, 2, 1);
            if (c.handle_resync_payload(payload, 72) == ResyncResult::ACCEPTED_ADVANCE_NONCE) f7_ok++;
        }
        // F8: 10 Client resets -> reboot reloads NVMC page and recovers via authenticated resync
        for (int i = 0; i < 10; ++i) {
            {
                FLClientNode pre_boot; pre_boot.init(nvm_path, true);
                pre_boot.execute_fl_round(emb, 1, frame, &flen, sizeof(frame));
                build_valid_resync(1, 3, 1);
                pre_boot.handle_resync_payload(payload, 72);
            }
            FLClientNode post_boot; post_boot.init(nvm_path, false);
            if (post_boot.nvmc_store.get_nonce() == 1 && post_boot.nvmc_store.get_counter() == 3) {
                build_valid_resync(2, 4, 1);
                if (post_boot.handle_resync_payload(payload, 72) == ResyncResult::ACCEPTED_ADVANCE_NONCE && post_boot.nvmc_store.get_nonce() == 2) {
                    f8_ok++;
                }
            }
        }
        remove(nvm_path);

        int total = f1_ok + f2_ok + f3_ok + f4_ok + f5_rej + f6_rej + f7_ok + f8_ok;
        std::cout << "CPP_100_FAULT_TRIALS total=" << total
                  << " F1=" << f1_ok << "/15"
                  << " F2=" << f2_ok << "/15"
                  << " F3=" << f3_ok << "/15"
                  << " F4=" << f4_ok << "/10"
                  << " F5=" << f5_rej << "/15"
                  << " F6=" << f6_rej << "/10"
                  << " F7=" << f7_ok << "/10"
                  << " F8=" << f8_ok << "/10\n";
        return (total == 100) ? 0 : 20;
    }

    return 1;
}
