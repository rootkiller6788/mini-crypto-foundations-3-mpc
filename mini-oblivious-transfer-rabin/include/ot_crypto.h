/*
 * ot_crypto.h ? Cryptographic Primitives for Oblivious Transfer
 *
 * L2-L3: Provides the cryptographic building blocks used by OT protocols.
 * Includes RSA, discrete log infrastructure, PRG, hash functions,
 * and commitment schemes.
 *
 * L4 - Hardness Assumptions:
 *   - Factoring assumption (for Rabin OT)
 *   - RSA assumption (for RSA-based OT)
 *   - DDH assumption (for DH-based OT, Naor-Pinkas)
 *   - Random oracle model
 *
 * Reference: Goldreich, "Foundations of Cryptography" Vol I-II
 * Courses: MIT 6.875, Stanford CS355, Princeton COS 433
 */

#ifndef OT_CRYPTO_H
#define OT_CRYPTO_H

#include "ot_core.h"
#include <stdint.h>

/* -- Hash Function Abstraction -- */
#define OT_HASH_OUTPUT_BYTES 32

typedef struct {
    uint8_t  state[64];
    uint64_t count;
    int      finalized;
} OTHashState;

void     ot_hash_init(OTHashState* hs);
void     ot_hash_update(OTHashState* hs, const uint8_t* data, size_t len);
void     ot_hash_final(OTHashState* hs, uint8_t* digest);
void     ot_hash_oneshot(const uint8_t* data, size_t len, uint8_t* digest);
void     ot_hash_combine(const uint8_t* a, size_t a_len,
                         const uint8_t* b, size_t b_len,
                         uint8_t* digest);

/* -- PRG (Pseudo-Random Generator) -- */
typedef struct {
    uint8_t  seed[OT_HASH_LEN];
    uint8_t  state[OT_HASH_LEN];
    uint64_t counter;
} OTPRG;

void  ot_prg_init(OTPRG* prg, const uint8_t* seed, size_t seed_len);
void  ot_prg_bytes(OTPRG* prg, uint8_t* out, size_t len);
void  ot_prg_reseed(OTPRG* prg, const uint8_t* extra, size_t extra_len);

/* -- Commitment Scheme (Pedersen-style) -- */
typedef struct {
    uint8_t  commitment[OT_HASH_LEN];
    uint8_t  opening[OT_HASH_LEN];
    int      committed;
} OTCommitment;

int  ot_commit(OTCommitment* com, const uint8_t* message, size_t msg_len);
int  ot_commit_open(const OTCommitment* com, const uint8_t* message, size_t msg_len,
                     const uint8_t* opening, size_t open_len);
void ot_commit_print(const OTCommitment* com);

/* -- RSA Key Generation (for RSA-based OT) -- */
typedef struct {
    uint8_t* n;       size_t n_len;
    uint8_t* e;       size_t e_len;      /* public exponent */
    uint8_t* d;       size_t d_len;      /* private exponent */
    uint8_t* p;       size_t p_len;
    uint8_t* q;       size_t q_len;
    int      initialized;
} RSAKeyPair;

RSAKeyPair* rsa_keygen(int bits);
void        rsa_key_free(RSAKeyPair* key);
int         rsa_encrypt(const RSAKeyPair* key,
                        const uint8_t* msg, size_t msg_len,
                        uint8_t* out, size_t* out_len);
int         rsa_decrypt(const RSAKeyPair* key,
                        const uint8_t* ct, size_t ct_len,
                        uint8_t* out, size_t* out_len);
int         rsa_sign(const RSAKeyPair* key,
                     const uint8_t* msg, size_t msg_len,
                     uint8_t* sig, size_t* sig_len);
int         rsa_verify(const RSAKeyPair* key,
                       const uint8_t* msg, size_t msg_len,
                       const uint8_t* sig, size_t sig_len);

/* -- DDH Group (for DH-based OT, Naor-Pinkas 1999) -- */
typedef struct {
    uint8_t* p;     size_t p_len;    /* prime modulus */
    uint8_t* q;     size_t q_len;    /* subgroup order */
    uint8_t* g;     size_t g_len;    /* generator */
    int      initialized;
} DDHGroup;

DDHGroup* ddh_group_create(int secparam);
void      ddh_group_free(DDHGroup* group);
int       ddh_group_exp(const DDHGroup* group,
                        const uint8_t* base, size_t base_len,
                        const uint8_t* exp, size_t exp_len,
                        uint8_t* out, size_t* out_len);

/* -- Randomness utilities -- */
void ot_random_bytes(uint8_t* buf, size_t len);
int  ot_random_int_range(int lo, int hi);
void ot_random_prime_candidate(uint8_t* buf, size_t len);

#endif /* OT_CRYPTO_H */
