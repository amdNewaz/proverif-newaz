#include "crypto_secp256k1.h"
#include <string.h>

// ==============================================================================
// 1. Constant-Time Memory Comparison & Secure Zeroization
// ==============================================================================

bool ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len) {
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static void secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

// ==============================================================================
// 2. Complete FIPS-202 Keccak-256 (Ethereum 0x01 padding, 24 rounds)
// ==============================================================================

static const uint64_t KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

static const uint8_t KECCAK_ROT[25] = {
    0,  1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14
};

#define ROTL64(x, y) ((y) == 0 ? (x) : (((x) << (y)) | ((x) >> (64 - (y)))))

static void keccak_f1600(uint64_t state[25]) {
    uint64_t C[5], D[5], B[25];
    for (int round = 0; round < 24; ++round) {
        // Theta
        for (int x = 0; x < 5; ++x) {
            C[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for (int x = 0; x < 5; ++x) {
            D[x] = C[(x + 4) % 5] ^ ROTL64(C[(x + 1) % 5], 1);
            for (int y = 0; y < 5; ++y) {
                state[x + 5 * y] ^= D[x];
            }
        }
        // Rho + Pi
        for (int x = 0; x < 5; ++x) {
            for (int y = 0; y < 5; ++y) {
                int idx = x + 5 * y;
                int new_x = y;
                int new_y = (2 * x + 3 * y) % 5;
                B[new_x + 5 * new_y] = ROTL64(state[idx], KECCAK_ROT[idx]);
            }
        }
        // Chi
        for (int y = 0; y < 5; ++y) {
            int row = 5 * y;
            for (int x = 0; x < 5; ++x) {
                state[row + x] = B[row + x] ^ ((~B[row + ((x + 1) % 5)]) & B[row + ((x + 2) % 5)]);
            }
        }
        // Iota
        state[0] ^= KECCAK_RC[round];
    }
}

void keccak256(const uint8_t *data, size_t len, uint8_t *hash_out) {
    uint64_t state[25];
    memset(state, 0, sizeof(state));
    const size_t rate_bytes = 136; // 1088 bits
    size_t block_pos = 0;

    for (size_t i = 0; i < len; ++i) {
        size_t lane = block_pos >> 3;
        size_t shift = (block_pos & 7U) * 8U;
        state[lane] ^= ((uint64_t)data[i]) << shift;
        block_pos++;
        if (block_pos == rate_bytes) {
            keccak_f1600(state);
            block_pos = 0;
        }
    }

    // Ethereum Keccak-256 padding: 0x01 ... 0x80
    state[block_pos >> 3] ^= (0x01ULL << ((block_pos & 7U) * 8U));
    state[(rate_bytes - 1) >> 3] ^= (0x80ULL << (((rate_bytes - 1) & 7U) * 8U));
    keccak_f1600(state);

    for (size_t i = 0; i < 32; ++i) {
        hash_out[i] = (uint8_t)(state[i >> 3] >> ((i & 7U) * 8U));
    }
}

// ==============================================================================
// 3. FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA-256
// ==============================================================================

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;
} Sha256Ctx;

static const uint32_t SHA256_K[64] = {
    0x428a2f98UL, 0x71374491UL, 0xb5c0fbcfUL, 0xe9b5dba5UL,
    0x3956c25bUL, 0x59f111f1UL, 0x923f82a4UL, 0xab1c5ed5UL,
    0xd807aa98UL, 0x12835b01UL, 0x243185beUL, 0x550c7dc3UL,
    0x72be5d74UL, 0x80deb1feUL, 0x9bdc06a7UL, 0xc19bf174UL,
    0xe49b69c1UL, 0xefbe4786UL, 0x0fc19dc6UL, 0x240ca1ccUL,
    0x2de92c6fUL, 0x4a7484aaUL, 0x5cb0a9dcUL, 0x76f988daUL,
    0x983e5152UL, 0xa831c66dUL, 0xb00327c8UL, 0xbf597fc7UL,
    0xc6e00bf3UL, 0xd5a79147UL, 0x06ca6351UL, 0x14292967UL,
    0x27b70a85UL, 0x2e1b2138UL, 0x4d2c6dfcUL, 0x53380d13UL,
    0x650a7354UL, 0x766a0abbUL, 0x81c2c92eUL, 0x92722c85UL,
    0xa2bfe8a1UL, 0xa81a664bUL, 0xc24b8b70UL, 0xc76c51a3UL,
    0xd192e819UL, 0xd6990624UL, 0xf40e3585UL, 0x106aa070UL,
    0x19a4c116UL, 0x1e376c08UL, 0x2748774cUL, 0x34b0bcb5UL,
    0x391c0cb3UL, 0x4ed8aa4aUL, 0x5b9cca4fUL, 0x682e6ff3UL,
    0x748f82eeUL, 0x78a5636fUL, 0x84c87814UL, 0x8cc70208UL,
    0x90befffaUL, 0xa4506cebUL, 0xbef9a3f7UL, 0xc67178f2UL
};

#define ROTR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_transform(Sha256Ctx *ctx, const uint8_t block[64]) {
    uint32_t m[64];
    for (int i = 0; i < 16; ++i) {
        m[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = ROTR32(m[i - 15], 7) ^ ROTR32(m[i - 15], 18) ^ (m[i - 15] >> 3);
        uint32_t s1 = ROTR32(m[i - 2], 17) ^ ROTR32(m[i - 2], 19) ^ (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }

    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = ROTR32(e, 6) ^ ROTR32(e, 11) ^ ROTR32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + SHA256_K[i] + m[i];
        uint32_t S0 = ROTR32(a, 2) ^ ROTR32(a, 13) ^ ROTR32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(Sha256Ctx *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667UL; ctx->state[1] = 0xbb67ae85UL;
    ctx->state[2] = 0x3c6ef372UL; ctx->state[3] = 0xa54ff53aUL;
    ctx->state[4] = 0x510e527fUL; ctx->state[5] = 0x9b05688cUL;
    ctx->state[6] = 0x1f83d9abUL; ctx->state[7] = 0x5be0cd19UL;
}

static void sha256_update(Sha256Ctx *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512ULL;
            ctx->datalen = 0;
        }
    }
}

static void sha256_final(Sha256Ctx *ctx, uint8_t hash_out[32]) {
    size_t i = ctx->datalen;
    if (ctx->datalen < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56) ctx->data[i++] = 0x00;
    } else {
        ctx->data[i++] = 0x80;
        while (i < 64) ctx->data[i++] = 0x00;
        sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }

    ctx->bitlen += (uint64_t)ctx->datalen * 8ULL;
    for (int j = 0; j < 8; ++j) {
        ctx->data[63 - j] = (uint8_t)((ctx->bitlen >> (j * 8)) & 0xFFU);
    }
    sha256_transform(ctx, ctx->data);

    for (int j = 0; j < 8; ++j) {
        hash_out[j * 4]     = (uint8_t)((ctx->state[j] >> 24) & 0xFFU);
        hash_out[j * 4 + 1] = (uint8_t)((ctx->state[j] >> 16) & 0xFFU);
        hash_out[j * 4 + 2] = (uint8_t)((ctx->state[j] >> 8) & 0xFFU);
        hash_out[j * 4 + 3] = (uint8_t)(ctx->state[j] & 0xFFU);
    }
}

void sha256(const uint8_t *data, size_t len, uint8_t *hash_out) {
    Sha256Ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, hash_out);
}

void hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len, uint8_t *mac_out) {
    uint8_t key_block[64];
    uint8_t k_ipad[64];
    uint8_t k_opad[64];
    memset(key_block, 0, sizeof(key_block));

    if (key_len > 64) {
        sha256(key, key_len, key_block);
    } else {
        memcpy(key_block, key, key_len);
    }

    for (size_t i = 0; i < 64; ++i) {
        k_ipad[i] = key_block[i] ^ 0x36U;
        k_opad[i] = key_block[i] ^ 0x5CU;
    }

    uint8_t inner_hash[32];
    Sha256Ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, k_ipad, 64);
    sha256_update(&ctx, data, data_len);
    sha256_final(&ctx, inner_hash);

    sha256_init(&ctx);
    sha256_update(&ctx, k_opad, 64);
    sha256_update(&ctx, inner_hash, 32);
    sha256_final(&ctx, mac_out);

    secure_zero(key_block, sizeof(key_block));
    secure_zero(k_ipad, sizeof(k_ipad));
    secure_zero(k_opad, sizeof(k_opad));
    secure_zero(inner_hash, sizeof(inner_hash));
}

// ==============================================================================
// 4. 256-bit Integer & secp256k1 Elliptic Curve Arithmetic (Static/Stack Only)
// ==============================================================================

typedef struct {
    uint32_t d[8]; // Little-endian 32-bit limbs (d[0] = LSB, d[7] = MSB)
} u256;

static const u256 SECP_P = {{
    0xFFFFFC2FUL, 0xFFFFFFFEUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL,
    0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL
}};

static const u256 SECP_P_MINUS_2 = {{
    0xFFFFFC2DUL, 0xFFFFFFFEUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL,
    0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL
}};

static const u256 SECP_N = {{
    0xD0364141UL, 0xBFD25E8CUL, 0xAF48A03BUL, 0xBAAEDCE6UL,
    0xFFFFFFFEUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL
}};

static const u256 SECP_N_MINUS_2 = {{
    0xD036413FUL, 0xBFD25E8CUL, 0xAF48A03BUL, 0xBAAEDCE6UL,
    0xFFFFFFFEUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL
}};

static const u256 SECP_N_HALF = {{
    0x681B20A0UL, 0xDFE92F46UL, 0x57A4501DUL, 0x5D576E73UL,
    0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL, 0x7FFFFFFFUL
}};

static const u256 SECP_GX = {{
    0x16F81798UL, 0x59F2815BUL, 0x2DCE28D9UL, 0x029BFCDBUL,
    0xCE870B07UL, 0x55A06295UL, 0xF9DCBBACUL, 0x79BE667EUL
}};

static const u256 SECP_GY = {{
    0xFB10D4B8UL, 0x9C47D08FUL, 0xA6855419UL, 0xFD17B448UL,
    0x0E1108A8UL, 0x5DA4FBFCUL, 0x26A3C465UL, 0x483ADA77UL
}};

static bool u256_is_zero(const u256 *a) {
    uint32_t acc = 0;
    for (int i = 0; i < 8; ++i) acc |= a->d[i];
    return acc == 0;
}

static int u256_cmp(const u256 *a, const u256 *b) {
    for (int i = 7; i >= 0; --i) {
        if (a->d[i] > b->d[i]) return 1;
        if (a->d[i] < b->d[i]) return -1;
    }
    return 0;
}

static void u256_from_be(u256 *out, const uint8_t be[32]) {
    for (int i = 0; i < 8; ++i) {
        int off = (7 - i) * 4;
        out->d[i] = ((uint32_t)be[off] << 24) |
                    ((uint32_t)be[off + 1] << 16) |
                    ((uint32_t)be[off + 2] << 8) |
                    ((uint32_t)be[off + 3]);
    }
}

static void u256_to_be(const u256 *in, uint8_t be_out[32]) {
    for (int i = 0; i < 8; ++i) {
        int off = (7 - i) * 4;
        be_out[off]     = (uint8_t)((in->d[i] >> 24) & 0xFFU);
        be_out[off + 1] = (uint8_t)((in->d[i] >> 16) & 0xFFU);
        be_out[off + 2] = (uint8_t)((in->d[i] >> 8) & 0xFFU);
        be_out[off + 3] = (uint8_t)(in->d[i] & 0xFFU);
    }
}

static uint32_t u256_add_raw(u256 *res, const u256 *a, const u256 *b) {
    uint64_t carry = 0;
    for (int i = 0; i < 8; ++i) {
        uint64_t s = (uint64_t)a->d[i] + b->d[i] + carry;
        res->d[i] = (uint32_t)(s & 0xFFFFFFFFULL);
        carry = s >> 32;
    }
    return (uint32_t)carry;
}

static uint32_t u256_sub_raw(u256 *res, const u256 *a, const u256 *b) {
    int64_t borrow = 0;
    for (int i = 0; i < 8; ++i) {
        int64_t d = (int64_t)a->d[i] - (int64_t)b->d[i] - borrow;
        if (d < 0) {
            d += 0x100000000LL;
            borrow = 1;
        } else {
            borrow = 0;
        }
        res->d[i] = (uint32_t)d;
    }
    return (uint32_t)borrow;
}

static void mod_add(u256 *res, const u256 *a, const u256 *b, const u256 *mod) {
    uint32_t carry = u256_add_raw(res, a, b);
    if (carry || u256_cmp(res, mod) >= 0) {
        u256_sub_raw(res, res, mod);
    }
}

static void mod_sub(u256 *res, const u256 *a, const u256 *b, const u256 *mod) {
    u256 tmp;
    if (u256_sub_raw(&tmp, a, b)) {
        u256_add_raw(&tmp, &tmp, mod);
    }
    *res = tmp;
}

static void mod_mul(u256 *res, const u256 *a, const u256 *b, const u256 *mod) {
    u256 acc;
    memset(&acc, 0, sizeof(acc));
    for (int i = 255; i >= 0; --i) {
        mod_add(&acc, &acc, &acc, mod);
        uint32_t bit = (b->d[i >> 5] >> (i & 31)) & 1U;
        if (bit) {
            mod_add(&acc, &acc, a, mod);
        }
    }
    *res = acc;
}

static void mod_pow(u256 *res, const u256 *base, const u256 *exp, const u256 *mod) {
    u256 acc, cur;
    memset(&acc, 0, sizeof(acc));
    acc.d[0] = 1;
    cur = *base;
    for (int i = 0; i < 256; ++i) {
        uint32_t bit = (exp->d[i >> 5] >> (i & 31)) & 1U;
        if (bit) {
            mod_mul(&acc, &acc, &cur, mod);
        }
        if (i < 255) {
            mod_mul(&cur, &cur, &cur, mod);
        }
    }
    *res = acc;
}

typedef struct {
    u256 x;
    u256 y;
    u256 z;
    bool inf;
} JacobianPoint;

static void ec_point_double(JacobianPoint *r, const JacobianPoint *p) {
    if (p->inf || u256_is_zero(&p->y)) {
        r->inf = true;
        return;
    }
    u256 y2, s, m, x3, y3, z3, t1, t2;
    mod_mul(&y2, &p->y, &p->y, &SECP_P);      // Y^2
    mod_mul(&s, &p->x, &y2, &SECP_P);         // X * Y^2
    mod_add(&s, &s, &s, &SECP_P);
    mod_add(&s, &s, &s, &SECP_P);             // S = 4 * X * Y^2

    mod_mul(&t1, &p->x, &p->x, &SECP_P);      // X^2
    mod_add(&m, &t1, &t1, &SECP_P);
    mod_add(&m, &m, &t1, &SECP_P);            // M = 3 * X^2 (a = 0 for secp256k1)

    mod_mul(&t1, &m, &m, &SECP_P);            // M^2
    mod_add(&t2, &s, &s, &SECP_P);            // 2S
    mod_sub(&x3, &t1, &t2, &SECP_P);          // X3 = M^2 - 2S

    mod_mul(&t1, &y2, &y2, &SECP_P);          // Y^4
    mod_add(&t1, &t1, &t1, &SECP_P);
    mod_add(&t1, &t1, &t1, &SECP_P);
    mod_add(&t1, &t1, &t1, &SECP_P);          // 8 * Y^4

    mod_sub(&t2, &s, &x3, &SECP_P);           // S - X3
    mod_mul(&t2, &m, &t2, &SECP_P);           // M * (S - X3)
    mod_sub(&y3, &t2, &t1, &SECP_P);          // Y3 = M(S - X3) - 8Y^4

    mod_mul(&z3, &p->y, &p->z, &SECP_P);
    mod_add(&z3, &z3, &z3, &SECP_P);          // Z3 = 2 * Y * Z

    r->x = x3; r->y = y3; r->z = z3; r->inf = false;
}

static void ec_point_add_mixed(JacobianPoint *r, const JacobianPoint *p, const u256 *qx, const u256 *qy) {
    if (p->inf) {
        r->x = *qx;
        r->y = *qy;
        memset(&r->z, 0, sizeof(r->z));
        r->z.d[0] = 1;
        r->inf = false;
        return;
    }

    u256 z1z1, u2, s2, h, hh, i, j, r_val, v, x3, y3, z3, t1;
    mod_mul(&z1z1, &p->z, &p->z, &SECP_P);
    mod_mul(&u2, qx, &z1z1, &SECP_P);
    mod_mul(&t1, &p->z, &z1z1, &SECP_P);
    mod_mul(&s2, qy, &t1, &SECP_P);

    mod_sub(&h, &u2, &p->x, &SECP_P);
    mod_sub(&r_val, &s2, &p->y, &SECP_P);

    if (u256_is_zero(&h)) {
        if (u256_is_zero(&r_val)) {
            ec_point_double(r, p);
        } else {
            r->inf = true;
        }
        return;
    }

    mod_add(&r_val, &r_val, &r_val, &SECP_P); // r = 2*(S2 - Y1)
    mod_mul(&hh, &h, &h, &SECP_P);
    mod_add(&i, &hh, &hh, &SECP_P);
    mod_add(&i, &i, &i, &SECP_P);             // I = 4 * H^2
    mod_mul(&j, &h, &i, &SECP_P);             // J = H * I
    mod_mul(&v, &p->x, &i, &SECP_P);          // V = X1 * I

    mod_mul(&x3, &r_val, &r_val, &SECP_P);
    mod_sub(&x3, &x3, &j, &SECP_P);
    mod_add(&t1, &v, &v, &SECP_P);
    mod_sub(&x3, &x3, &t1, &SECP_P);          // X3 = r^2 - J - 2V

    mod_sub(&t1, &v, &x3, &SECP_P);
    mod_mul(&y3, &r_val, &t1, &SECP_P);
    mod_mul(&t1, &p->y, &j, &SECP_P);
    mod_add(&t1, &t1, &t1, &SECP_P);
    mod_sub(&y3, &y3, &t1, &SECP_P);          // Y3 = r(V - X3) - 2*Y1*J

    mod_mul(&z3, &p->z, &h, &SECP_P);
    mod_add(&z3, &z3, &z3, &SECP_P);          // Z3 = 2 * Z1 * H

    r->x = x3; r->y = y3; r->z = z3; r->inf = false;
}

static bool ec_scalar_mult_base(const u256 *k, u256 *x_out, u256 *y_out) {
    JacobianPoint acc;
    acc.inf = true;
    memset(&acc.x, 0, sizeof(acc.x));
    memset(&acc.y, 0, sizeof(acc.y));
    memset(&acc.z, 0, sizeof(acc.z));

    for (int i = 255; i >= 0; --i) {
        if (!acc.inf) {
            ec_point_double(&acc, &acc);
        }
        uint32_t bit = (k->d[i >> 5] >> (i & 31)) & 1U;
        if (bit) {
            ec_point_add_mixed(&acc, &acc, &SECP_GX, &SECP_GY);
        }
    }

    if (acc.inf || u256_is_zero(&acc.z)) return false;

    u256 z_inv, z_inv2, z_inv3;
    mod_pow(&z_inv, &acc.z, &SECP_P_MINUS_2, &SECP_P);
    mod_mul(&z_inv2, &z_inv, &z_inv, &SECP_P);
    mod_mul(&z_inv3, &z_inv2, &z_inv, &SECP_P);
    mod_mul(x_out, &acc.x, &z_inv2, &SECP_P);
    mod_mul(y_out, &acc.y, &z_inv3, &SECP_P);
    return true;
}

static bool scalar_is_valid(const u256 *k) {
    return !u256_is_zero(k) && u256_cmp(k, &SECP_N) < 0;
}

// ==============================================================================
// 5. Public Keys, Wallet Derivation, RFC 6979 Signing, RLP & ABI Encoding
// ==============================================================================

bool derive_eth_address(const uint8_t sk[32], uint8_t addr_out[20]) {
    u256 k, px, py;
    u256_from_be(&k, sk);
    if (!scalar_is_valid(&k)) {
        secure_zero(&k, sizeof(k));
        return false;
    }
    bool ok = ec_scalar_mult_base(&k, &px, &py);
    secure_zero(&k, sizeof(k));
    if (!ok) return false;

    uint8_t pub[64];
    u256_to_be(&px, pub);
    u256_to_be(&py, pub + 32);

    uint8_t digest[32];
    keccak256(pub, 64, digest);
    memcpy(addr_out, digest + 12, 20);
    return true;
}

static bool rfc6979_generate_k(const uint8_t sk[32], const uint8_t digest32[32], u256 *k_out) {
    uint8_t V[32], K[32], buf[32 + 1 + 32 + 32];
    memset(V, 0x01, 32);
    memset(K, 0x00, 32);

    memcpy(buf, V, 32);
    buf[32] = 0x00;
    memcpy(buf + 33, sk, 32);
    memcpy(buf + 65, digest32, 32);
    hmac_sha256(K, 32, buf, 97, K);
    hmac_sha256(K, 32, V, 32, V);

    memcpy(buf, V, 32);
    buf[32] = 0x01;
    hmac_sha256(K, 32, buf, 97, K);
    hmac_sha256(K, 32, V, 32, V);

    bool found = false;
    for (int attempt = 0; attempt < 16; ++attempt) {
        hmac_sha256(K, 32, V, 32, V);
        u256_from_be(k_out, V);
        if (scalar_is_valid(k_out)) {
            found = true;
            break;
        }
        memcpy(buf, V, 32);
        buf[32] = 0x00;
        hmac_sha256(K, 32, buf, 33, K);
        hmac_sha256(K, 32, V, 32, V);
    }

    secure_zero(V, sizeof(V));
    secure_zero(K, sizeof(K));
    secure_zero(buf, sizeof(buf));
    return found;
}

bool ecdsa_sign_secp256k1(
    const uint8_t sk[32],
    const uint8_t digest32[32],
    uint8_t r_out[32],
    uint8_t s_out[32],
    uint8_t *recid_out
) {
    u256 d, z, k, rx, ry, r, s, k_inv, tmp;
    u256_from_be(&d, sk);
    if (!scalar_is_valid(&d)) {
        secure_zero(&d, sizeof(d));
        return false;
    }

    u256_from_be(&z, digest32);
    if (u256_cmp(&z, &SECP_N) >= 0) {
        u256_sub_raw(&z, &z, &SECP_N);
    }

    if (!rfc6979_generate_k(sk, digest32, &k)) {
        secure_zero(&d, sizeof(d));
        return false;
    }

    if (!ec_scalar_mult_base(&k, &rx, &ry)) {
        secure_zero(&d, sizeof(d));
        secure_zero(&k, sizeof(k));
        return false;
    }

    r = rx;
    uint8_t overflow = 0;
    if (u256_cmp(&r, &SECP_N) >= 0) {
        u256_sub_raw(&r, &r, &SECP_N);
        overflow = 2;
    }
    if (u256_is_zero(&r)) {
        secure_zero(&d, sizeof(d));
        secure_zero(&k, sizeof(k));
        return false;
    }

    mod_pow(&k_inv, &k, &SECP_N_MINUS_2, &SECP_N);
    mod_mul(&tmp, &r, &d, &SECP_N);
    mod_add(&tmp, &tmp, &z, &SECP_N);
    mod_mul(&s, &k_inv, &tmp, &SECP_N);

    if (u256_is_zero(&s)) {
        secure_zero(&d, sizeof(d));
        secure_zero(&k, sizeof(k));
        return false;
    }

    uint8_t recid = (uint8_t)((ry.d[0] & 1U) | overflow);
    // EIP-2 low-S canonical normalization
    if (u256_cmp(&s, &SECP_N_HALF) > 0) {
        u256_sub_raw(&s, &SECP_N, &s);
        recid ^= 1U;
    }

    u256_to_be(&r, r_out);
    u256_to_be(&s, s_out);
    *recid_out = recid;

    secure_zero(&d, sizeof(d));
    secure_zero(&k, sizeof(k));
    secure_zero(&k_inv, sizeof(k_inv));
    return true;
}

// ==============================================================================
// 6. Solidity ABI + RLP Encoder for EIP-155 Legacy Transactions
// ==============================================================================

void abi_encode_anchor_model_update(
    uint32_t round_idx,
    const uint8_t model_hash[32],
    uint8_t calldata_out[68]
) {
    // keccak256("anchorModelUpdate(uint256,bytes32)")[0:4] == 0xf35287ad
    static const uint8_t SELECTOR[4] = {0xf3, 0x52, 0x87, 0xad};
    memcpy(calldata_out, SELECTOR, 4);
    memset(calldata_out + 4, 0, 28);
    calldata_out[32] = (uint8_t)((round_idx >> 24) & 0xFFU);
    calldata_out[33] = (uint8_t)((round_idx >> 16) & 0xFFU);
    calldata_out[34] = (uint8_t)((round_idx >> 8) & 0xFFU);
    calldata_out[35] = (uint8_t)(round_idx & 0xFFU);
    memcpy(calldata_out + 36, model_hash, 32);
}

static size_t uint64_to_be_trimmed(uint64_t val, uint8_t out[8]) {
    if (val == 0) return 0;
    size_t len = 0;
    uint8_t tmp[8];
    while (val > 0) {
        tmp[len++] = (uint8_t)(val & 0xFFU);
        val >>= 8;
    }
    for (size_t i = 0; i < len; ++i) {
        out[i] = tmp[len - 1 - i];
    }
    return len;
}

static size_t rlp_encode_bytes(const uint8_t *in, size_t len, uint8_t *out, size_t cap) {
    if (len == 1 && in[0] < 0x80) {
        if (cap < 1) return 0;
        out[0] = in[0];
        return 1;
    }
    if (len < 56) {
        if (cap < 1 + len) return 0;
        out[0] = (uint8_t)(0x80U + len);
        if (len > 0) memcpy(out + 1, in, len);
        return 1 + len;
    }
    uint8_t len_be[8];
    size_t ll = uint64_to_be_trimmed((uint64_t)len, len_be);
    if (cap < 1 + ll + len) return 0;
    out[0] = (uint8_t)(0xB7U + ll);
    memcpy(out + 1, len_be, ll);
    memcpy(out + 1 + ll, in, len);
    return 1 + ll + len;
}

static size_t rlp_encode_uint64(uint64_t val, uint8_t *out, size_t cap) {
    uint8_t buf[8];
    size_t len = uint64_to_be_trimmed(val, buf);
    return rlp_encode_bytes(buf, len, out, cap);
}

static size_t rlp_encode_scalar32(const uint8_t s[32], uint8_t *out, size_t cap) {
    size_t skip = 0;
    while (skip < 32 && s[skip] == 0) ++skip;
    return rlp_encode_bytes(s + skip, 32 - skip, out, cap);
}

static size_t rlp_wrap_list(const uint8_t *body, size_t body_len, uint8_t *out, size_t cap) {
    if (body_len < 56) {
        if (cap < 1 + body_len) return 0;
        out[0] = (uint8_t)(0xC0U + body_len);
        memcpy(out + 1, body, body_len);
        return 1 + body_len;
    }
    uint8_t len_be[8];
    size_t ll = uint64_to_be_trimmed((uint64_t)body_len, len_be);
    if (cap < 1 + ll + body_len) return 0;
    out[0] = (uint8_t)(0xF7U + ll);
    memcpy(out + 1, len_be, ll);
    memcpy(out + 1 + ll, body, body_len);
    return 1 + ll + body_len;
}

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
    size_t tx_out_max
) {
    if (!sk || !to_address || !tx_out || !tx_len) return false;
    if (data_len > 0 && !data) return false;

    uint8_t body[512];
    size_t pos = 0;
    size_t w = 0;

    auto append_u64 = [&](uint64_t v) -> bool {
        w = rlp_encode_uint64(v, body + pos, sizeof(body) - pos);
        if (w == 0) return false;
        pos += w;
        return true;
    };
    auto append_bytes = [&](const uint8_t *p, size_t n) -> bool {
        w = rlp_encode_bytes(p, n, body + pos, sizeof(body) - pos);
        if (w == 0) return false;
        pos += w;
        return true;
    };

    if (!append_u64(nonce)) return false;
    if (!append_u64(gas_price)) return false;
    if (!append_u64(gas_limit)) return false;
    if (!append_bytes(to_address, 20)) return false;
    if (!append_u64(value)) return false;
    if (!append_bytes(data, data_len)) return false;

    size_t common_prefix_len = pos;

    // EIP-155 signing pre-image appends [chainId, 0, 0]
    if (!append_u64(chain_id)) return false;
    if (!append_u64(0)) return false;
    if (!append_u64(0)) return false;

    uint8_t preimage_rlp[520];
    size_t preimage_len = rlp_wrap_list(body, pos, preimage_rlp, sizeof(preimage_rlp));
    if (preimage_len == 0) return false;

    uint8_t sighash[32];
    keccak256(preimage_rlp, preimage_len, sighash);

    uint8_t r[32], s[32], recid = 0;
    if (!ecdsa_sign_secp256k1(sk, sighash, r, s, &recid)) {
        return false;
    }

    // Encode final signed RLP replacing [chainId, 0, 0] with [v, r, s]
    pos = common_prefix_len;
    uint64_t v_val = (uint64_t)chain_id * 2ULL + 35ULL + (uint64_t)recid;
    if (!append_u64(v_val)) return false;

    w = rlp_encode_scalar32(r, body + pos, sizeof(body) - pos);
    if (w == 0) return false;
    pos += w;

    w = rlp_encode_scalar32(s, body + pos, sizeof(body) - pos);
    if (w == 0) return false;
    pos += w;

    size_t total_len = rlp_wrap_list(body, pos, tx_out, tx_out_max);
    if (total_len == 0) return false;

    *tx_len = total_len;
    return true;
}
