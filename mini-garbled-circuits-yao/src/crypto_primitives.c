/*
 * crypto_primitives.c - Lightweight Cryptographic Primitives for GC
 *
 * Provides educational implementations of:
 * - Toy Block Cipher (SPN structure with 4 rounds)
 * - CTR-mode PRG for wire label generation
 * - Davies-Meyer PRF for garbled row encryption
 * - Correlation-robust hash functions
 *
 * L3 Math Structures: SPN cipher structure, GF(2^8) S-box, MDS-like mixing
 * L5 Algorithms: Key schedule, encryption/decryption, PRG expansion
 * L8 Advanced: Correlation-robust hash (circular security)
 *
 * IMPORTANT: This is EDUCATIONAL code. The ToyCipher is deliberately
 * simplified. For production garbled circuits, use AES-NI + SHA-256.
 *
 * Reference: Bellare-Hoang-Rogaway (CCS 2012), Zahur-Rosulev-Evans (2015)
 */

#include "crypto_primitives.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

/* =========================================================================
 * L3: 4-bit S-box (nibble-based for simplicity, 16 entries)
 * ========================================================================= */

static const uint8_t SBOX[16] = {
    0xE, 0x4, 0xD, 0x1, 0x2, 0xF, 0xB, 0x8,
    0x3, 0xA, 0x6, 0xC, 0x5, 0x9, 0x0, 0x7
};

static const uint8_t SBOX_INV[16] = {
    0xE, 0x3, 0x4, 0x8, 0x1, 0xC, 0xA, 0xF,
    0x7, 0xD, 0x9, 0x6, 0xB, 0x2, 0x0, 0x5
};

static uint8_t sbox(uint8_t nibble) {
    return SBOX[nibble & 0xF];
}

static uint8_t sbox_inv(uint8_t nibble) {
    return SBOX_INV[nibble & 0xF];
}

/* Apply S-box to all 16 bytes (each byte is split into two nibbles) */
static void sub_bytes(uint8_t state[16]) {
    for (int i = 0; i < 16; i++) {
        uint8_t hi = sbox(state[i] >> 4);
        uint8_t lo = sbox(state[i] & 0xF);
        state[i] = (hi << 4) | lo;
    }
}

static void sub_bytes_inv(uint8_t state[16]) {
    for (int i = 0; i < 16; i++) {
        uint8_t hi = sbox_inv(state[i] >> 4);
        uint8_t lo = sbox_inv(state[i] & 0xF);
        state[i] = (hi << 4) | lo;
    }
}

/* Shift rows: rotate row i by i positions (4x4 matrix over bytes) */
static void shift_rows(uint8_t state[16]) {
    uint8_t t;
    t = state[1]; state[1] = state[5]; state[5] = state[9];
    state[9] = state[13]; state[13] = t;
    t = state[2]; state[2] = state[10];
    uint8_t u = state[6]; state[6] = state[14];
    state[10] = t; state[14] = u;
    t = state[15]; state[15] = state[11]; state[11] = state[7];
    state[7] = state[3]; state[3] = t;
}

static void shift_rows_inv(uint8_t state[16]) {
    uint8_t t;
    t = state[13]; state[13] = state[9]; state[9] = state[5];
    state[5] = state[1]; state[1] = t;
    t = state[2]; state[2] = state[10];
    uint8_t u = state[6]; state[6] = state[14];
    state[10] = t; state[14] = u;
    t = state[3]; state[3] = state[7]; state[7] = state[11];
    state[11] = state[15]; state[15] = t;
}

/* Multiply by 2 in GF(2^8) with irreducible x^8 + x^4 + x^3 + x + 1 */
static uint8_t gf256_mul2(uint8_t x) {
    uint8_t result = (x << 1);
    if (x & 0x80) result ^= 0x1B;
    return result;
}

static void mix_columns(uint8_t state[16]) {
    for (int col = 0; col < 4; col++) {
        int i = col * 4;
        uint8_t a = state[i], b = state[i+1], c = state[i+2], d = state[i+3];
        state[i]   = gf256_mul2(a) ^ gf256_mul2(b) ^ b ^ c ^ d;
        state[i+1] = a ^ gf256_mul2(b) ^ gf256_mul2(c) ^ c ^ d;
        state[i+2] = a ^ b ^ gf256_mul2(c) ^ gf256_mul2(d) ^ d;
        state[i+3] = gf256_mul2(a) ^ a ^ b ^ c ^ gf256_mul2(d);
    }
}

static void mix_columns_inv(uint8_t state[16]) {
    for (int col = 0; col < 4; col++) {
        int i = col * 4;
        uint8_t a = state[i], b = state[i+1], c = state[i+2], d = state[i+3];
        uint8_t a2 = gf256_mul2(a), b2 = gf256_mul2(b), c2 = gf256_mul2(c), d2 = gf256_mul2(d);
        uint8_t a4 = gf256_mul2(a2), b4 = gf256_mul2(b2), c4 = gf256_mul2(c2), d4 = gf256_mul2(d2);
        uint8_t a8 = gf256_mul2(a4), b8 = gf256_mul2(b4), c8 = gf256_mul2(c4), d8 = gf256_mul2(d4);
        state[i]   = a8 ^ b4 ^ b2 ^ b ^ c ^ c4 ^ d2 ^ d;
        state[i+1] = a ^ a2 ^ b8 ^ b ^ c4 ^ c2 ^ d4 ^ d2;
        state[i+2] = a2 ^ a ^ b2 ^ b ^ c8 ^ c ^ d4 ^ d;
        state[i+3] = a4 ^ a ^ b ^ b2 ^ c2 ^ c ^ d8 ^ d;
    }
}

static void add_round_key(uint8_t state[16], const uint8_t key[16]) {
    for (int i = 0; i < 16; i++) state[i] ^= key[i];
}

/* Key schedule: derive round keys from master key */
static void key_schedule(ToyCipher* cipher, const uint8_t key[16]) {
    memcpy(cipher->round_keys[0], key, 16);
    for (int r = 1; r <= CIPHER_ROUNDS; r++) {
        memcpy(cipher->round_keys[r], cipher->round_keys[r-1], 16);
        uint8_t first = cipher->round_keys[r][0];
        for (int i = 0; i < 15; i++) {
            cipher->round_keys[r][i] = cipher->round_keys[r][i+1];
        }
        cipher->round_keys[r][15] = first;
        cipher->round_keys[r][0] ^= (uint8_t)r;
        uint8_t b = cipher->round_keys[r][0];
        cipher->round_keys[r][0] = (sbox(b >> 4) << 4) | sbox(b & 0xF);
    }
}

/* =========================================================================
 * L5: ToyCipher API
 * ========================================================================= */

void tc_init(ToyCipher* cipher, const uint8_t key[16]) {
    cipher->rounds = CIPHER_ROUNDS;
    key_schedule(cipher, key);
}

void tc_encrypt(const ToyCipher* cipher,
                const uint8_t plain[16],
                uint8_t ct[16]) {
    memcpy(ct, plain, 16);
    add_round_key(ct, cipher->round_keys[0]);
    for (int r = 1; r <= cipher->rounds; r++) {
        sub_bytes(ct);
        shift_rows(ct);
        if (r < cipher->rounds) mix_columns(ct);
        add_round_key(ct, cipher->round_keys[r]);
    }
}

void tc_decrypt(const ToyCipher* cipher,
                const uint8_t ct[16],
                uint8_t plain[16]) {
    memcpy(plain, ct, 16);
    for (int r = cipher->rounds; r >= 1; r--) {
        add_round_key(plain, cipher->round_keys[r]);
        if (r < cipher->rounds) mix_columns_inv(plain);
        shift_rows_inv(plain);
        sub_bytes_inv(plain);
    }
    add_round_key(plain, cipher->round_keys[0]);
}

/* =========================================================================
 * L3: PRG (CTR mode)
 * ========================================================================= */

void prg_init(PRG* prg, const uint8_t seed[16]) {
    tc_init(&prg->cipher, seed);
    prg->counter = 0;
    prg->buffer_pos = 16;
}

void prg_generate(PRG* prg, uint8_t* output, int len) {
    int remaining = len;
    while (remaining > 0) {
        if (prg->buffer_pos >= 16) {
            uint8_t counter_bytes[16];
            memset(counter_bytes, 0, 16);
            counter_bytes[0] = (prg->counter >> 56) & 0xFF;
            counter_bytes[1] = (prg->counter >> 48) & 0xFF;
            counter_bytes[2] = (prg->counter >> 40) & 0xFF;
            counter_bytes[3] = (prg->counter >> 32) & 0xFF;
            counter_bytes[4] = (prg->counter >> 24) & 0xFF;
            counter_bytes[5] = (prg->counter >> 16) & 0xFF;
            counter_bytes[6] = (prg->counter >> 8) & 0xFF;
            counter_bytes[7] = prg->counter & 0xFF;
            tc_encrypt(&prg->cipher, counter_bytes, prg->buffer);
            prg->counter++;
            prg->buffer_pos = 0;
        }
        int copy = 16 - prg->buffer_pos;
        if (copy > remaining) copy = remaining;
        memcpy(output, prg->buffer + prg->buffer_pos, copy);
        prg->buffer_pos += copy;
        output += copy;
        remaining -= copy;
    }
}

WireLabel prg_random_label(PRG* prg) {
    WireLabel label;
    prg_generate(prg, label.bytes, WIRE_LABEL_BYTES);
    return label;
}

/* =========================================================================
 * L3: Davies-Meyer PRF
 * ========================================================================= */

void prf_davies_meyer(const uint8_t key[16],
                      const uint8_t input[16],
                      uint8_t output[16]) {
    ToyCipher cipher;
    tc_init(&cipher, key);
    uint8_t encrypted[16];
    tc_encrypt(&cipher, input, encrypted);
    for (int i = 0; i < 16; i++) output[i] = encrypted[i] ^ input[i];
}

/* =========================================================================
 * L8: Correlation-Robust Hash Functions
 * ========================================================================= */

WireLabel cp_hash_cr(const WireLabel* key, int index) {
    uint8_t input[16];
    memset(input, 0, 16);
    input[0] = (index >> 24) & 0xFF;
    input[1] = (index >> 16) & 0xFF;
    input[2] = (index >> 8) & 0xFF;
    input[3] = index & 0xFF;
    uint8_t output[16];
    prf_davies_meyer(key->bytes, input, output);
    WireLabel result;
    memcpy(result.bytes, output, WIRE_LABEL_BYTES);
    return result;
}

WireLabel cp_hash_cr_xor(const WireLabel* key, const WireLabel* delta, int index) {
    WireLabel h1 = cp_hash_cr(key, index);
    WireLabel key_xor_delta = wl_xor(key, delta);
    WireLabel h2 = cp_hash_cr(&key_xor_delta, index);
    return wl_xor(&h1, &h2);
}

WireLabel cp_hash_circular(const WireLabel* key, int index, int tweak) {
    int combined_index = (index << 8) | (tweak & 0xFF);
    return cp_hash_cr(key, combined_index);
}

WireLabel cp_hash_2key(const WireLabel* k1, const WireLabel* k2, int index) {
    WireLabel h1 = cp_hash_cr(k1, index);
    WireLabel h2 = cp_hash_cr(k2, index);
    return wl_xor(&h1, &h2);
}
/* =========================================================================
 * L3: Utility Functions
 * ========================================================================= */

int cp_constant_time_eq(const uint8_t* a, const uint8_t* b, int len) {
    uint8_t diff = 0;
    for (int i = 0; i < len; i++) diff |= (a[i] ^ b[i]);
    return (diff == 0) ? 1 : 0;
}

void cp_xor_16(const uint8_t* a, const uint8_t* b, uint8_t* output) {
    for (int i = 0; i < 16; i++) output[i] = a[i] ^ b[i];
}

/* File-scoped PRNG state - shared between simple_rand64 and srand64 */
static uint64_t g_prng_state = 0;
static int g_prng_seeded = 0;

void cp_random_bytes(uint8_t* buffer, int len) {
    if (!g_prng_seeded) {
        g_prng_state = (uint64_t)time(NULL) ^ (uint64_t)clock();
        if (g_prng_state == 0) g_prng_state = 123456789012345ULL;
        g_prng_seeded = 1;
    }
    for (int i = 0; i < len; i++) {
        g_prng_state ^= g_prng_state >> 12;
        g_prng_state ^= g_prng_state << 25;
        g_prng_state ^= g_prng_state >> 27;
        buffer[i] = (uint8_t)((g_prng_state * 2685821657736338717ULL) >> 56);
    }
}

uint64_t cp_simple_rand64(void) {
    if (!g_prng_seeded) {
        g_prng_state = (uint64_t)time(NULL) ^ ((uint64_t)clock() << 32);
        if (g_prng_state == 0) g_prng_state = 987654321098765ULL;
        g_prng_seeded = 1;
    }
    g_prng_state ^= g_prng_state >> 12;
    g_prng_state ^= g_prng_state << 25;
    g_prng_state ^= g_prng_state >> 27;
    return g_prng_state * 2685821657736338717ULL;
}

void cp_simple_srand64(uint64_t seed) {
    g_prng_state = seed;
    if (g_prng_state == 0) g_prng_state = 987654321098765ULL;
    g_prng_seeded = 1;
}

/* Deterministic PRNG state (separate for isolation) */
static uint64_t det_state = 0;
static int det_mode = 0;

void cp_set_deterministic(uint64_t seed) {
    det_state = seed;
    det_mode = 1;
}

uint64_t cp_get_deterministic(void) {
    if (det_mode) {
        det_state ^= det_state >> 12;
        det_state ^= det_state << 25;
        det_state ^= det_state >> 27;
        return det_state * 2685821657736338717ULL;
    }
    return cp_simple_rand64();
}

uint8_t cp_random_byte_det(void) {
    return (uint8_t)(cp_get_deterministic() >> 56);
}

void cp_random_bytes_det(uint8_t* buffer, int len) {
    for (int i = 0; i < len; i++) {
        buffer[i] = cp_random_byte_det();
    }
}