#ifndef NVMC_STORAGE_H
#define NVMC_STORAGE_H

#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#if defined(ARDUINO_ARCH_MBED)
#include "FlashIAP.h"
#else
#include <stdio.h>
#endif

/**
 * @brief Append-Only NVMC Flash Storage Driver for nRF52840 / POSIX Test Harness
 * Paper Reference: Section IV-A (Non-Volatile Flash Endurance Analysis)
 *
 * Flash Page Layout (4,096 bytes = 1,024 x 32-bit hardware write words):
 * - Header (Words 0..4, 20 bytes):
 *     [0] NVMC_EPOCH_MAGIC (0x4E564D31 = "NVM1")
 *     [1] base_nonce (uint32_t)
 *     [2] base_counter_lo (uint32_t)
 *     [3] base_counter_hi (uint32_t)
 *     [4] base_round (uint32_t)
 * - Append-Only Delta Slots (Words 5..1023, 1,019 single-word 4-byte writes/page):
 *     Bit 31:    0 = programmed slot (erased NOR flash bit is 1, so 0 marks used)
 *     Bit 30:    pending_tx flag (1 = tx awaiting resolution, 0 = resolved/idle)
 *     Bits 24..29: d_round (0..63 delta from base_round)
 *     Bits 16..23: d_nonce (0..255 delta from base_nonce)
 *     Bits 0..15:  d_counter (0..65535 delta from base_counter)
 *
 * When all 1,019 append slots are used OR a field delta exceeds slot range,
 * the 4 KB page is erased once and re-seeded with a new epoch header.
 * At 10^4 rated erase cycles/page, endurance is > 1.019 x 10^7 updates (~1,024/page).
 */

#define NVMC_PAGE_SIZE       4096
#define NVMC_WORDS_PER_PAGE  (NVMC_PAGE_SIZE / 4)
#define NVMC_HEADER_WORDS    5
#define NVMC_EPOCH_MAGIC     0x4E564D31UL

class NVMCStorage {
private:
#if !defined(ARDUINO_ARCH_MBED)
    uint32_t page_words[NVMC_WORDS_PER_PAGE];
#endif
    uint32_t base_nonce;
    uint64_t base_counter;
    uint32_t base_round;

    uint32_t current_nonce;
    uint64_t current_counter;
    uint32_t current_round;
    bool current_pending;

    size_t next_slot_idx;
    uint32_t erase_count;

    const char *backing_file_path;
#if defined(ARDUINO_ARCH_MBED)
    uint32_t flash_page_addr;
    bool flash_ready;
#endif

    void sync_page_from_backing() {
#if defined(ARDUINO_ARCH_MBED)
        // Direct flash reads performed in init() to save 4 KB SRAM on nRF52840
#else
        if (backing_file_path != nullptr) {
            FILE *fp = fopen(backing_file_path, "rb");
            if (fp != nullptr) {
                size_t nread = fread(page_words, 1, NVMC_PAGE_SIZE, fp);
                fclose(fp);
                if (nread == NVMC_PAGE_SIZE) {
                    return;
                }
            }
        }
        memset(page_words, 0xFF, NVMC_PAGE_SIZE);
#endif
    }

    void flush_word_to_backing(size_t word_idx, uint32_t value) {
#if defined(ARDUINO_ARCH_MBED)
        if (flash_ready) {
            mbed::FlashIAP flash;
            if (flash.init() == 0) {
                flash.program(&value, flash_page_addr + word_idx * 4, 4);
                flash.deinit();
            }
        }
#else
        (void)word_idx;
        (void)value;
        if (backing_file_path != nullptr) {
            FILE *fp = fopen(backing_file_path, "wb");
            if (fp != nullptr) {
                fwrite(page_words, 1, NVMC_PAGE_SIZE, fp);
                fclose(fp);
            }
        }
#endif
    }

    void erase_and_write_epoch(uint32_t nonce, uint64_t counter, uint32_t fl_round, bool pending) {
        erase_count++;

        base_nonce = nonce;
        base_counter = counter;
        base_round = fl_round;

        uint32_t hdr[NVMC_HEADER_WORDS + 1];
        hdr[0] = NVMC_EPOCH_MAGIC;
        hdr[1] = base_nonce;
        hdr[2] = (uint32_t)(base_counter & 0xFFFFFFFFULL);
        hdr[3] = (uint32_t)((base_counter >> 32) & 0xFFFFFFFFULL);
        hdr[4] = base_round;
        hdr[5] = (pending ? (1UL << 30) : 0UL); // Bit 31 = 0, deltas = 0
        next_slot_idx = NVMC_HEADER_WORDS + 1;

        current_nonce = nonce;
        current_counter = counter;
        current_round = fl_round;
        current_pending = pending;

#if defined(ARDUINO_ARCH_MBED)
        if (flash_ready) {
            mbed::FlashIAP flash;
            if (flash.init() == 0) {
                flash.erase(flash_page_addr, NVMC_PAGE_SIZE);
                flash.program(hdr, flash_page_addr, sizeof(hdr));
                flash.deinit();
            }
        }
#else
        memset(page_words, 0xFF, NVMC_PAGE_SIZE);
        memcpy(page_words, hdr, sizeof(hdr));
        if (backing_file_path != nullptr) {
            FILE *fp = fopen(backing_file_path, "wb");
            if (fp != nullptr) {
                fwrite(page_words, 1, NVMC_PAGE_SIZE, fp);
                fclose(fp);
            }
        }
#endif
    }

    bool write_next_slot(uint32_t new_nonce, uint64_t new_counter, uint32_t new_round, bool pending) {
        bool fits = (next_slot_idx < NVMC_WORDS_PER_PAGE) &&
                    (new_nonce >= base_nonce && (new_nonce - base_nonce) <= 255U) &&
                    (new_counter >= base_counter && (new_counter - base_counter) <= 65535ULL) &&
                    (new_round >= base_round && (new_round - base_round) <= 63U);

        if (!fits) {
            erase_and_write_epoch(new_nonce, new_counter, new_round, pending);
            return true;
        }

        uint32_t d_r = (uint32_t)(new_round - base_round) & 0x3FUL;
        uint32_t d_n = (uint32_t)(new_nonce - base_nonce) & 0xFFUL;
        uint32_t d_c = (uint32_t)(new_counter - base_counter) & 0xFFFFUL;

        uint32_t slot = (pending ? (1UL << 30) : 0UL) |
                        (d_r << 24) |
                        (d_n << 16) |
                        d_c;

#if !defined(ARDUINO_ARCH_MBED)
        // NOR Flash bit-AND semantics: only 1->0 transitions allowed without erase
        page_words[next_slot_idx] &= slot;
#endif
        flush_word_to_backing(next_slot_idx, slot);
        next_slot_idx++;

        current_nonce = new_nonce;
        current_counter = new_counter;
        current_round = new_round;
        current_pending = pending;
        return true;
    }

public:
    NVMCStorage()
        : base_nonce(0), base_counter(0), base_round(1),
          current_nonce(0), current_counter(0), current_round(1), current_pending(false),
          next_slot_idx(NVMC_HEADER_WORDS), erase_count(0), backing_file_path(nullptr) {
#if !defined(ARDUINO_ARCH_MBED)
        memset(page_words, 0xFF, NVMC_PAGE_SIZE);
#else
        flash_page_addr = 0;
        flash_ready = false;
#endif
    }

    void init(const char *backing_path = nullptr, bool force_clean_erase = false) {
        backing_file_path = backing_path;
#if defined(ARDUINO_ARCH_MBED)
        mbed::FlashIAP flash;
        if (flash.init() == 0) {
            // Reserve final 4 KB page of internal 1 MB flash
            uint32_t flash_start = flash.get_flash_start();
            uint32_t flash_size = flash.get_flash_size();
            flash_page_addr = flash_start + flash_size - NVMC_PAGE_SIZE;
            flash_ready = true;
            flash.deinit();
        }
#endif
        if (force_clean_erase) {
            erase_count = 0;
            erase_and_write_epoch(0, 0, 1, false);
            return;
        }

#if defined(ARDUINO_ARCH_MBED)
        uint32_t hdr[NVMC_HEADER_WORDS];
        memset(hdr, 0xFF, sizeof(hdr));
        if (flash_ready) {
            mbed::FlashIAP flash;
            if (flash.init() == 0) {
                flash.read(hdr, flash_page_addr, sizeof(hdr));
                flash.deinit();
            }
        }
        if (hdr[0] != NVMC_EPOCH_MAGIC) {
            erase_and_write_epoch(0, 0, 1, false);
            return;
        }
        base_nonce = hdr[1];
        base_counter = ((uint64_t)hdr[3] << 32) | (uint64_t)hdr[2];
        base_round = hdr[4];
#else
        sync_page_from_backing();

        if (page_words[0] != NVMC_EPOCH_MAGIC) {
            erase_and_write_epoch(0, 0, 1, false);
            return;
        }

        base_nonce = page_words[1];
        base_counter = ((uint64_t)page_words[3] << 32) | (uint64_t)page_words[2];
        base_round = page_words[4];
#endif

        current_nonce = base_nonce;
        current_counter = base_counter;
        current_round = base_round;
        current_pending = false;
        next_slot_idx = NVMC_HEADER_WORDS;

        // Scan append-only slots to recover most recent valid committed state
#if defined(ARDUINO_ARCH_MBED)
        if (flash_ready) {
            mbed::FlashIAP flash;
            if (flash.init() == 0) {
                for (size_t i = NVMC_HEADER_WORDS; i < NVMC_WORDS_PER_PAGE; ++i) {
                    uint32_t w = 0xFFFFFFFFUL;
                    flash.read(&w, flash_page_addr + i * 4, 4);
                    if (w == 0xFFFFFFFFUL) break;
                    if ((w & (1UL << 31)) == 0) {
                        current_pending = ((w >> 30) & 1UL) != 0;
                        current_round = base_round + ((w >> 24) & 0x3FUL);
                        current_nonce = base_nonce + ((w >> 16) & 0xFFUL);
                        current_counter = base_counter + (uint64_t)(w & 0xFFFFUL);
                        next_slot_idx = i + 1;
                    }
                }
                flash.deinit();
            }
        }
#else
        for (size_t i = NVMC_HEADER_WORDS; i < NVMC_WORDS_PER_PAGE; ++i) {
            uint32_t w = page_words[i];
            if (w == 0xFFFFFFFFUL) {
                break;
            }
            if ((w & (1UL << 31)) == 0) {
                current_pending = ((w >> 30) & 1UL) != 0;
                current_round = base_round + ((w >> 24) & 0x3FUL);
                current_nonce = base_nonce + ((w >> 16) & 0xFFUL);
                current_counter = base_counter + (uint64_t)(w & 0xFFFFUL);
                next_slot_idx = i + 1;
            }
        }
#endif
    }

    uint32_t get_nonce() const { return current_nonce; }
    uint64_t get_counter() const { return current_counter; }
    uint32_t get_round() const { return current_round; }
    bool is_pending() const { return current_pending; }
    uint32_t get_erase_count() const { return erase_count; }
    size_t get_used_slots() const { return next_slot_idx - NVMC_HEADER_WORDS; }

    /**
     * @brief Persist state transition after validated authenticated recovery.
     * Strictly requires new_counter > current_counter (Anti-Replay).
     */
    bool commit_resync(uint32_t new_nonce, uint64_t new_counter, uint32_t fl_round, bool pending = false) {
        if (new_counter <= current_counter) {
            return false;
        }
        return write_next_slot(new_nonce, new_counter, fl_round, pending);
    }

    /**
     * @brief Persist pending tx lock after offline signing (does NOT modify ctr_prev).
     */
    bool mark_tx_signed(uint32_t tx_nonce, uint32_t fl_round) {
        return write_next_slot(tx_nonce, current_counter, fl_round, true);
    }

    /**
     * @brief Advance nonce upon normal confirmation ack (does NOT modify ctr_prev).
     */
    bool commit_normal_confirm(uint32_t confirmed_nonce, uint32_t next_fl_round) {
        return write_next_slot(confirmed_nonce + 1, current_counter, next_fl_round, false);
    }

    /**
     * @brief Persist FL round transition once unlocked (does NOT modify ctr_prev).
     */
    bool update_round(uint32_t next_fl_round) {
        return write_next_slot(current_nonce, current_counter, next_fl_round, current_pending);
    }
};

#endif // NVMC_STORAGE_H
