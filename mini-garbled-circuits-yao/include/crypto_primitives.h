/*
 * crypto_primitives.h - Lightweight Cryptographic Primitives for GC
 *
 * L3 Mathematical Structures: PRG, PRF, hash functions, AES-like constructs
 * L5 Algorithms: Simplified AES round function, Davies-Meyer hash, PRG expansion
 * L8 Advanced: Correlation-robust hash, circular correlation robustness
 *
 * Garbled circuits require specific cryptographic properties:
 *   - A PRG for generating wire labels
 *   - A PRF/encryption scheme for garbled row encryption
 *   - Correlation-robustness for Free-XOR security
 *   - Circular correlation-robustness for Half-Gates security
 *
 * This module provides lightweight, educational implementations of these
 * primitives. For production use, standard AES and SHA-256 should be used.
 *
 * We implement a toy block cipher (ToyCipher) with a 128-bit key and
 * 128-bit block, using 4 rounds of a simple SPN structure.
 * This is NOT cryptographically secure; it's for demonstration only.
 *
 * References:
 *   Bellare-Hoang-Rogaway (CCS 2012) - correlation robustness
 *   Zahur-Rosulek-Evans (Eurocrypt 2015) - circular correlation robustness
 *   Kolesnikov-Schneider (ICALP 2008) - Free-XOR hash requirements
 *
 * Courses: Stanford CS355, MIT 6.875
 */

#ifndef CRYPTO_PRIMITIVES_H
#define CRYPTO_PRIMITIVES_H

#include "wire_label.h"
#include <stdint.h>

/* =========================================================================
 * L3: Toy Block Cipher (Educational SPN Cipher)
 * ========================================================================= */

#define CIPHER_BLOCK_SIZE  16
#define CIPHER_KEY_SIZE    16
#define CIPHER_ROUNDS      4

/* ToyCipher state */
typedef struct {
    uint8_t round_keys[CIPHER_ROUNDS + 1][CIPHER_BLOCK_SIZE];
    int     rounds;
} ToyCipher;

/* Initialize the toy cipher with a 128-bit key */
void tc_init(ToyCipher* cipher, const uint8_t key[CIPHER_KEY_SIZE]);

/* Encrypt a single 128-bit block */
void tc_encrypt(const ToyCipher* cipher,
                const uint8_t plain[CIPHER_BLOCK_SIZE],
                uint8_t ciphertext[CIPHER_BLOCK_SIZE]);

/* Decrypt a single 128-bit block */
void tc_decrypt(const ToyCipher* cipher,
                const uint8_t ct[CIPHER_BLOCK_SIZE],
                uint8_t plain[CIPHER_BLOCK_SIZE]);

/* =========================================================================
 * L3: Pseudo-Random Generator (PRG)
 * ========================================================================= */

#define PRG_SEED_SIZE  16
#define PRG_OUTPUT_MAX 1024

/* CTR-mode PRG: encrypts counter values with the ToyCipher */
typedef struct {
    ToyCipher cipher;
    uint64_t  counter;
    uint8_t   buffer[CIPHER_BLOCK_SIZE];
    int       buffer_pos;
} PRG;

/* Seed the PRG with 16 bytes */
void prg_init(PRG* prg, const uint8_t seed[PRG_SEED_SIZE]);

/* Generate pseudo-random bytes */
void prg_generate(PRG* prg, uint8_t* output, int len);

/* Generate a random wire label using PRG */
WireLabel prg_random_label(PRG* prg);

/* =========================================================================
 * L3: Pseudo-Random Function (PRF) / Key Derivation
 * ========================================================================= */

/* Davies-Meyer construction: H(key, input) = E_{key}(input) XOR input */
void prf_davies_meyer(const uint8_t key[CIPHER_KEY_SIZE],
                      const uint8_t input[CIPHER_BLOCK_SIZE],
                      uint8_t output[CIPHER_BLOCK_SIZE]);

/* H(k, i) as a PRF:  H(k, i) = PRF_k(i)
 * Used as the correlation-robust hash in garbled circuits.
 * key = wire label (128-bit), index = 32-bit gate index, output = 128-bit */
WireLabel cp_hash_cr(const WireLabel* key, int index);

/* H(k, i) XOR H(k XOR Delta, i)  ¡ª used in Free-XOR security proof.
 * Correlation-robustness ensures this looks random.
 * Delta is the Free-XOR global offset R. */
WireLabel cp_hash_cr_xor(const WireLabel* key, const WireLabel* delta, int index);

/* =========================================================================
 * L8: Correlation-Robust Hash
 * ========================================================================= */

/* Circular correlation-robust hash for half-gates.
 * H(k, i) such that H(k, i) XOR H(k XOR R, i) = R for all i when
 * H is correlation-robust.
 * The Free-XOR offset R ensures XOR gate output labels satisfy the invariant. */
WireLabel cp_hash_circular(const WireLabel* key, int index, int tweak);

/* 2-key hash: H(k1, k2, i) = H(k1, i) XOR H(k2, i)
 * Used in garbled row encryption. */
WireLabel cp_hash_2key(const WireLabel* k1, const WireLabel* k2, int index);

/* =========================================================================
 * L3: Utility Functions
 * ========================================================================= */

/* Constant-time comparison of two 16-byte arrays. Returns 1 if equal. */
int cp_constant_time_eq(const uint8_t* a, const uint8_t* b, int len);

/* XOR two 16-byte arrays into output */
void cp_xor_16(const uint8_t* a, const uint8_t* b, uint8_t* output);

/* Fill buffer with random bytes (from system entropy if available) */
void cp_random_bytes(uint8_t* buffer, int len);

/* Simple 64-bit PRNG for seeding (LCG-based, NOT cryptographic) */
uint64_t cp_simple_rand64(void);
void cp_simple_srand64(uint64_t seed);

#endif /* CRYPTO_PRIMITIVES_H */
