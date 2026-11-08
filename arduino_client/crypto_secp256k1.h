#ifndef CRYPTO_SECP256K1_H
#define CRYPTO_SECP256K1_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/**
 * @brief Embedded Cryptography Module for nRF52840 / Portable C++
 * Paper Reference: Section III-B, III-C, IV-A & Table IV
 * - Full Keccak-256 (Ethereum standard 0x01 domain pad, 24 rounds)
 * - FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA-256
 * - Constant-time byte comparison ct_memcmp
 * - RFC 6979 deterministic secp256k1 ECDSA (low-S, recovery ID)
 * - EIP-155 RLP transaction encoder & Solidity anchorModelUpdate ABI encoder
 */

void keccak256(const uint8_t *data, size_t len, uint8_t *hash_out);
void sha256(const uint8_t *data, size_t len, uint8_t *hash_out);
void hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len, uint8_t *mac_out);
bool ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len);

bool derive_eth_address(const uint8_t sk[32], uint8_t addr_out[20]);

bool ecdsa_sign_secp256k1(
    const uint8_t sk[32],
    const uint8_t digest32[32],
    uint8_t r_out[32],
    uint8_t s_out[32],
    uint8_t *recid_out
);

/**
 * @brief ABI-encode anchorModelUpdate(uint256 round, bytes32 modelHash) -> 68 bytes.
 */
void abi_encode_anchor_model_update(
    uint32_t round_idx,
    const uint8_t model_hash[32],
    uint8_t calldata_out[68]
);

/**
 * @brief Sign an EIP-155 legacy Ethereum transaction with deterministic secp256k1 ECDSA.
 * tx_out must have capacity for the RLP payload (SIGNED_TX_SIZE = 286 bytes covers all standard calls).
 */
bool sign_ethereum_tx(
    const uint8_t *sk,
    uint32_t nonce,
    uint64_t gas_price,
    uint64_t gas_limit,
    const uint8_t *to_address,
    uint64_t value,
    const uint8_t *data,
    size_t data_len,
    uint32_t chain_id,
    uint8_t *tx_out,
    size_t *tx_len,
    size_t tx_out_max = 286
);

#endif // CRYPTO_SECP256K1_H
