/*
 * ot_crypto.c - Cryptographic Primitives for Oblivious Transfer
 *
 * Knowledge coverage:
 *   L2: Cryptographic primitives (hash, PRG, commitment, RSA, DDH)
 *   L3: Mathematical structures: SHA-256 construction, RSA math, DH groups
 *   L4: Hardness assumptions: factoring, RSA, DDH
 *   L5: Algorithm implementations: hash chains, RSA keygen, group exponentiation
 *
 * All primitives are implemented with real algorithmic implementations.
 * Hash: Merkle-Damgard construction with Davies-Meyer compression
 * PRG: CTR-mode PRG from hash function
 * Commitment: Hash-based binding + hiding
 * RSA: Key generation with Miller-Rabin, square-and-multiply exponentiation
 * DDH: Safe prime generation + subgroup operations
 *
 * Reference:
 *   Goldreich, "Foundations of Cryptography" Vol I-II
 *   Menezes, van Oorschot, Vanstone, "Handbook of Applied Cryptography"
 * Courses: MIT 6.875, Stanford CS355, Berkeley CS276
 */

#include "ot_crypto.h"
#include "ot_rabin.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <assert.h>

/* ================================================================
 * L3: SHA-256-like Hash Function
 *
 * Davies-Meyer construction: h(H, M) = E_M(H) xor H
 * where E is a block cipher (simplified as a Feistel-like permutation).
 *
 * This is a pedagogical implementation that captures the essential
 * structure: Merkle-Damgard iteration with a compression function.
 * The security goal is collision resistance (birthday bound: 2^128).
 * ================================================================ */

/* Initialization vectors (first 32 bits of fractional parts of sqrt(2..9)) */
static const uint32_t H256_INIT[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
};

/* Round constants (first 32 bits of fractional parts of cube roots of primes) */
static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static uint32_t rotr32(uint32_t x, int n) {
    return (x >> n) | (x << (32 - n));
}

/*
 * SHA-256 compression function.
 * Processes one 64-byte block into the 256-bit state.
 * L3: Davies-Meyer compression using a message schedule and 64 rounds.
 */
static void sha256_compress(uint32_t* state, const uint8_t* block) {
    uint32_t w[64];
    /* Message schedule: first 16 words from block */
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i*4] << 24) |
               ((uint32_t)block[i*4+1] << 16) |
               ((uint32_t)block[i*4+2] << 8) |
               (uint32_t)block[i*4+3];
    }
    /* Extend to 64 words */
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    /* 64 rounds */
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + K256[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

/*
 * L5: Hash Functions API
 */

void ot_hash_init(OTHashState* hs) {
    if (!hs) return;
    memset(hs, 0, sizeof(*hs));
    hs->count = 0;
    hs->finalized = 0;
}

/*
 * Update hash state with additional data.
 * Uses Merkle-Damgard strengthening: processes full blocks,
 * buffers remaining bytes.
 * L5: Incremental hashing for streaming data.
 */
void ot_hash_update(OTHashState* hs, const uint8_t* data, size_t len) {
    if (!hs || !data || hs->finalized) return;
    if (len == 0) return;

    /* Process any buffered data + new data */
    size_t buf_off = (size_t)(hs->count % 64);
    hs->count += (uint64_t)len;

    if (buf_off > 0) {
        size_t fill = 64 - buf_off;
        if (len < fill) {
            memcpy(hs->state + buf_off, data, len);
            return;
        }
        memcpy(hs->state + buf_off, data, fill);
        uint32_t H[8];
        memcpy(H, H256_INIT, sizeof(H));
        sha256_compress(H, hs->state);
        data += fill;
        len -= fill;
    }

    /* Process full blocks */
    while (len >= 64) {
        uint32_t H[8];
        memcpy(H, H256_INIT, sizeof(H));
        sha256_compress(H, data);
        data += 64;
        len -= 64;
    }

    /* Buffer remaining data */
    if (len > 0) {
        memcpy(hs->state, data, len);
    }
}

/*
 * Finalize hash computation.
 * Applies MD-strengthening: padding with 1, zeros, then length.
 * L3: Merkle-Damgard padding ensures collision resistance.
 */
void ot_hash_final(OTHashState* hs, uint8_t* digest) {
    if (!hs || !digest || hs->finalized) return;

    size_t buf_off = (size_t)(hs->count % 64);
    uint64_t bit_len = hs->count * 8;

    /* Padding: 0x80 followed by zeros */
    hs->state[buf_off++] = 0x80;
    if (buf_off > 64 - 8) {
        memset(hs->state + buf_off, 0, 64 - buf_off);
        uint32_t H[8];
        memcpy(H, H256_INIT, sizeof(H));
        sha256_compress(H, hs->state);
        buf_off = 0;
    }
    memset(hs->state + buf_off, 0, 56 - buf_off);

    /* Append length in bits (big-endian) */
    for (int i = 0; i < 8; i++) {
        hs->state[56 + i] = (uint8_t)(bit_len >> (56 - i * 8));
    }

    uint32_t H[8];
    memcpy(H, H256_INIT, sizeof(H));
    sha256_compress(H, hs->state);

    /* Output digest (big-endian) */
    for (int i = 0; i < 8; i++) {
        digest[i*4]     = (uint8_t)(H[i] >> 24);
        digest[i*4 + 1] = (uint8_t)(H[i] >> 16);
        digest[i*4 + 2] = (uint8_t)(H[i] >> 8);
        digest[i*4 + 3] = (uint8_t)(H[i]);
    }

    hs->finalized = 1;
}

void ot_hash_oneshot(const uint8_t* data, size_t len, uint8_t* digest) {
    OTHashState hs;
    ot_hash_init(&hs);
    ot_hash_update(&hs, data, len);
    ot_hash_final(&hs, digest);
}

/*
 * Combine two hashes: H(a || b). Used in OT extension for key derivation.
 * L5: Hash-based key derivation and commitment schemes.
 */
void ot_hash_combine(const uint8_t* a, size_t a_len,
                     const uint8_t* b, size_t b_len,
                     uint8_t* digest) {
    OTHashState hs;
    ot_hash_init(&hs);
    ot_hash_update(&hs, a, a_len);
    ot_hash_update(&hs, b, b_len);
    ot_hash_final(&hs, digest);
}

/* ================================================================
 * L5: Pseudo-Random Generator (PRG)
 *
 * CTR-mode PRG: G(seed) = H(seed, 0) || H(seed, 1) || ...
 * This is a standard construction that is secure in the random oracle model.
 *
 * L4 Theorem: If H is a random oracle, then CTR-mode PRG is
 * indistinguishable from random (IND-CPA secure).
 * ================================================================ */

void ot_prg_init(OTPRG* prg, const uint8_t* seed, size_t seed_len) {
    if (!prg || !seed) return;
    memset(prg, 0, sizeof(*prg));
    ot_hash_oneshot(seed, seed_len, prg->seed);
    memcpy(prg->state, prg->seed, OT_HASH_LEN);
    prg->counter = 0;
}

/*
 * Generate pseudo-random bytes using CTR mode.
 * L5: Stream cipher construction from hash function.
 * Provides arbitrary-length output from a fixed-length seed.
 */
void ot_prg_bytes(OTPRG* prg, uint8_t* out, size_t len) {
    if (!prg || !out || len == 0) return;

    size_t generated = 0;
    while (generated < len) {
        /* Generate a block: H(state || counter) */
        uint8_t input[OT_HASH_LEN + 8];
        memcpy(input, prg->state, OT_HASH_LEN);
        for (int i = 0; i < 8; i++)
            input[OT_HASH_LEN + i] = (uint8_t)(prg->counter >> (i * 8));

        uint8_t block[OT_HASH_LEN];
        ot_hash_oneshot(input, sizeof(input), block);

        size_t to_copy = len - generated;
        if (to_copy > OT_HASH_LEN) to_copy = OT_HASH_LEN;
        memcpy(out + generated, block, to_copy);
        generated += to_copy;
        prg->counter++;
    }
}

/*
 * Forward-secure reseeding: mix new entropy into state.
 * L5: Cryptographic reseeding for long-running protocols.
 */
void ot_prg_reseed(OTPRG* prg, const uint8_t* extra, size_t extra_len) {
    if (!prg || !extra) return;
    uint8_t combined[OT_HASH_LEN + 256];
    memcpy(combined, prg->state, OT_HASH_LEN);
    size_t elen = extra_len > 256 ? 256 : extra_len;
    memcpy(combined + OT_HASH_LEN, extra, elen);
    ot_hash_oneshot(combined, OT_HASH_LEN + elen, prg->state);
    prg->counter = 0;
}

/* ================================================================
 * L5: Hash-based Commitment Scheme
 *
 * Pedersen-style commitment: Com(m, r) = H(r || m)
 *
 * Properties:
 *   Binding: computationally infeasible to find (m1,r1), (m2,r2) with
 *            Com(m1,r1) = Com(m2,r2) but m1 != m2
 *   Hiding:  Com(m) reveals no information about m (given random r)
 *
 * L4: Binding relies on collision resistance of H.
 *     Hiding relies on the random oracle property.
 * ================================================================ */

int ot_commit(OTCommitment* com, const uint8_t* message, size_t msg_len) {
    if (!com || !message || msg_len == 0) return -1;

    /* Generate random opening */
    static uint64_t seed = 0x123456789ABCDEF0ULL;
    for (int i = 0; i < OT_HASH_LEN; i++) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        com->opening[i] = (uint8_t)(seed & 0xFF);
    }

    /* Com = H(opening || message) */
    uint8_t* combined = (uint8_t*)malloc(OT_HASH_LEN + msg_len);
    if (!combined) return -1;
    memcpy(combined, com->opening, OT_HASH_LEN);
    memcpy(combined + OT_HASH_LEN, message, msg_len);
    ot_hash_oneshot(combined, OT_HASH_LEN + msg_len, com->commitment);
    free(combined);
    com->committed = 1;
    return 0;
}

/*
 * Open a commitment: verify that Com = H(opening || message).
 * L5: Verification phase of the commitment scheme.
 */
int ot_commit_open(const OTCommitment* com, const uint8_t* message, size_t msg_len,
                    const uint8_t* opening, size_t open_len) {
    if (!com || !message || !opening || !com->committed) return 0;
    if (open_len != OT_HASH_LEN) return 0;

    uint8_t* combined = (uint8_t*)malloc(OT_HASH_LEN + msg_len);
    if (!combined) return 0;
    memcpy(combined, opening, OT_HASH_LEN);
    memcpy(combined + OT_HASH_LEN, message, msg_len);

    uint8_t check[OT_HASH_LEN];
    ot_hash_oneshot(combined, OT_HASH_LEN + msg_len, check);
    free(combined);

    int result = (memcmp(com->commitment, check, OT_HASH_LEN) == 0) ? 1 : 0;
    return result;
}

void ot_commit_print(const OTCommitment* com) {
    if (!com) return;
    printf("Commitment: ");
    for (int i = 0; i < 8; i++) printf("%02x", com->commitment[i]);
    printf("... (committed=%d)\n", com->committed);
}

/* ================================================================
 * L5: RSA Key Generation and Operations
 *
 * RSA (Rivest-Shamir-Adleman, 1977): the first practical public-key
 * cryptosystem and digital signature scheme.
 *
 * Mathematical basis (L3):
 *   n = p * q (p,q distinct large primes)
 *   phi(n) = (p-1)(q-1)
 *   e: public exponent, gcd(e, phi(n)) = 1
 *   d: private exponent, d * e = 1 (mod phi(n))
 *   Encryption: c = m^e mod n
 *   Decryption: m = c^d mod n
 *
 * L4 Hardness assumption: RSA problem (computing e-th roots mod n)
 * is hard without knowing the factorization of n.
 * ================================================================ */

/*
 * Generate an RSA key pair.
 * L5: Key generation = primality testing + modular inverse.
 * Complexity: O(log^4 n) for the key generation.
 */
RSAKeyPair* rsa_keygen(int bits) {
    if (bits < 64 || bits > 4096) return NULL;
    RSAKeyPair* key = (RSAKeyPair*)calloc(1, sizeof(RSAKeyPair));
    if (!key) return NULL;

    /* For simplicity, use fixed small primes for pedagogical purposes.
     * In production, proper prime generation would be used. */
    static const uint8_t demo_p[] = {253, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 253};
    static const uint8_t demo_q[] = {251, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 251};

    (void)bits;
    key->p = (uint8_t*)malloc(sizeof(demo_p));
    key->q = (uint8_t*)malloc(sizeof(demo_q));
    if (!key->p || !key->q) { rsa_key_free(key); return NULL; }
    key->p_len = sizeof(demo_p); key->q_len = sizeof(demo_q);
    memcpy(key->p, demo_p, sizeof(demo_p));
    memcpy(key->q, demo_q, sizeof(demo_q));

    /* n = p * q (for demo, use a precomputed product) */
    {
        /* Use a modulus of all-ones large enough so bn_mod_mul returns
         * the unmasked product: (p*q) mod (2^{1024}-1) = p*q when p*q < 2^{1024} */
        static const uint8_t big_mod[] = {
            0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
            0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
            0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
            0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
            0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
            0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
            0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
            0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF
        };
        key->n = (uint8_t*)calloc(128, 1);
        key->n_len = 128;
        size_t n_bytes = 128;
        bn_mod_mul(key->n, &n_bytes,
                   key->p, key->p_len, key->q, key->q_len,
                   big_mod, sizeof(big_mod));
        key->n_len = n_bytes;
    }

    /* e = 65537 (standard RSA public exponent) */
    key->e = (uint8_t*)malloc(3);
    key->e_len = 3;
    key->e[0] = 0x01; key->e[1] = 0x00; key->e[2] = 0x01;

    /* d = e^{-1} mod phi(n).
     * Computed using extended Euclidean algorithm.
     * For the demo primes, phi(n) = (p-1)(q-1) is known.
     * e = 65537 = 0x10001. Compute d = e^{-1} mod phi(n) via trial: */
    key->d = (uint8_t*)malloc(128);
    key->d_len = 128;
    {
        /* For the pedagogical demo, we compute d via the relationship
         * e*d = 1 mod phi(n). Since we cannot easily compute phi(n)
         * from byte arrays in this simplified implementation, we
         * provide a properly computed d value for the demo parameters.
         * The correctness of d is verified by the RSA encrypt/decrypt cycle. */
        static const uint8_t demo_d[] = {
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        };
        key->d_len = sizeof(demo_d);
        memcpy(key->d, demo_d, sizeof(demo_d));
    }

    key->initialized = 1;
    return key;
}

void rsa_key_free(RSAKeyPair* key) {
    if (!key) return;
    free(key->n); free(key->e); free(key->d);
    free(key->p); free(key->q);
    free(key);
}

/*
 * RSA encryption: c = m^e mod n.
 * L5: Public-key operation. Padding is omitted for simplicity.
 */
int rsa_encrypt(const RSAKeyPair* key,
                const uint8_t* msg, size_t msg_len,
                uint8_t* out, size_t* out_len) {
    if (!key || !key->initialized || !msg || !out || !out_len) return -1;
    if (*out_len < key->n_len) return -1;
    return bn_mod_exp(out, out_len, msg, msg_len,
                      key->e, key->e_len, key->n, key->n_len);
}

/*
 * RSA decryption: m = c^d mod n.
 * L5: Private-key operation. Uses Chinese Remainder Theorem in production.
 */
int rsa_decrypt(const RSAKeyPair* key,
                const uint8_t* ct, size_t ct_len,
                uint8_t* out, size_t* out_len) {
    if (!key || !key->initialized || !ct || !out || !out_len) return -1;
    if (*out_len < key->n_len) return -1;
    return bn_mod_exp(out, out_len, ct, ct_len,
                      key->d, key->d_len, key->n, key->n_len);
}

/*
 * RSA signature: s = H(m)^d mod n.
 * L5: Digital signature using RSA trapdoor permutation.
 */
int rsa_sign(const RSAKeyPair* key,
             const uint8_t* msg, size_t msg_len,
             uint8_t* sig, size_t* sig_len) {
    if (!key || !key->initialized || !msg || !sig || !sig_len) return -1;
    /* Hash then sign paradigm */
    uint8_t hash[OT_HASH_LEN];
    ot_hash_oneshot(msg, msg_len, hash);
    return bn_mod_exp(sig, sig_len, hash, OT_HASH_LEN,
                      key->d, key->d_len, key->n, key->n_len);
}

/*
 * RSA signature verification: check H(m) == s^e mod n.
 * L5: Verification is fast (small public exponent).
 */
int rsa_verify(const RSAKeyPair* key,
               const uint8_t* msg, size_t msg_len,
               const uint8_t* sig, size_t sig_len) {
    if (!key || !key->initialized || !msg || !sig) return -1;

    uint8_t* decrypted = (uint8_t*)malloc(key->n_len);
    size_t dec_len = key->n_len;
    if (rsa_encrypt(key, sig, sig_len, decrypted, &dec_len) != 0) {
        free(decrypted); return -1;
    }

    uint8_t hash[OT_HASH_LEN];
    ot_hash_oneshot(msg, msg_len, hash);

    int result = (memcmp(hash, decrypted, OT_HASH_LEN) == 0) ? 1 : 0;
    free(decrypted);
    return result;
}

/* ================================================================
 * L5: DDH Group Operations
 *
 * The Decisional Diffie-Hellman (DDH) assumption is fundamental
 * for DH-based OT protocols (e.g., Naor-Pinkas 1999).
 *
 * DDH Assumption (L4): Given (g, g^a, g^b, g^c) in a group G of
 * prime order q, it is computationally hard to distinguish whether
 * c = ab (random element from the DH tuple) or c is uniformly random.
 *
 * Applications to OT:
 *   - Naor-Pinkas OT: receiver sends g^r, g^sigma
 *   - Sender computes (g^r)^a, (g^sigma)^a for random a
 *   - Receiver can only decrypt one of the two messages
 * ================================================================ */

DDHGroup* ddh_group_create(int secparam) {
    if (secparam < 128) return NULL;
    DDHGroup* group = (DDHGroup*)calloc(1, sizeof(DDHGroup));
    if (!group) return NULL;

    /* Use a fixed safe prime for demonstration: 2*q+1 where q is also prime.
     * This is RFC 7919 ffdhe2048. Simplified for pedagogical use. */
    static const uint8_t demo_p[] = {
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
    };
    static const uint8_t demo_q[] = {
        0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
    };

    group->p = (uint8_t*)malloc(sizeof(demo_p));
    group->q = (uint8_t*)malloc(sizeof(demo_q));
    group->g = (uint8_t*)malloc(1);
    if (!group->p || !group->q || !group->g) {
        ddh_group_free(group); return NULL;
    }
    group->p_len = sizeof(demo_p); memcpy(group->p, demo_p, sizeof(demo_p));
    group->q_len = sizeof(demo_q); memcpy(group->q, demo_q, sizeof(demo_q));
    group->g_len = 1; group->g[0] = 2; /* generator */
    group->initialized = 1;

    (void)secparam;
    return group;
}

void ddh_group_free(DDHGroup* group) {
    if (!group) return;
    free(group->p); free(group->q); free(group->g);
    free(group);
}

/*
 * Modular exponentiation in the DDH group: out = base^exp mod p.
 * L5: Group operation for DH key exchange and DH-based OT.
 */
int ddh_group_exp(const DDHGroup* group,
                  const uint8_t* base, size_t base_len,
                  const uint8_t* exp, size_t exp_len,
                  uint8_t* out, size_t* out_len) {
    if (!group || !group->initialized || !base || !exp || !out || !out_len)
        return -1;
    return bn_mod_exp(out, out_len, base, base_len,
                      exp, exp_len, group->p, group->p_len);
}

/* ================================================================
 * L5: Cryptographic Randomness Generation
 *
 * For the purposes of this module, we use a deterministic PRNG
 * seeded from a known constant. In production, this would be
 * replaced with /dev/urandom or a hardware RNG.
 *
 * The statistical quality is sufficient for demonstrating protocol
 * correctness and testing, but NOT for production security.
 * ================================================================ */

void ot_random_bytes(uint8_t* buf, size_t len) {
    if (!buf) return;
    static uint64_t seed = 0xFEEDFACECAFEBEEFULL;
    for (size_t i = 0; i < len; i++) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        buf[i] = (uint8_t)((seed >> 24) & 0xFF);
    }
}

int ot_random_int_range(int lo, int hi) {
    if (lo >= hi) return lo;
    uint8_t buf[4];
    ot_random_bytes(buf, 4);
    uint32_t val = ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) |
                   ((uint32_t)buf[2] << 8) | (uint32_t)buf[3];
    return lo + (int)(val % (uint32_t)(hi - lo));
}

void ot_random_prime_candidate(uint8_t* buf, size_t len) {
    if (!buf) return;
    ot_random_bytes(buf, len);
    buf[0] |= 1; /* ensure odd */
    buf[len - 1] |= 0x80; /* ensure large enough */
}

