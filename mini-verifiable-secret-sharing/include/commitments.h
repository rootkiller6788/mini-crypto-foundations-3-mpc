/*
 * commitments.h — Cryptographic Commitment Schemes
 *
 * Implements various commitment schemes used as building blocks
 * in verifiable secret sharing and MPC protocols.
 *
 * Schemes implemented:
 *   1. Pedersen Commitment: Com(m, r) = g^m * h^r
 *      - Perfectly hiding, computationally binding (under DL)
 *   2. Simple Hash Commitment: Com(m, r) = H(m || r)
 *      - Computationally hiding and binding (under collision resistance)
 *   3. ElGamal-based Commitment
 *   4. Fujisaki-Okamoto (integer) commitment
 *
 * Knowledge coverage:
 *   L1: Commitment scheme (commit phase, reveal/open phase)
 *   L2: Hiding property, binding property
 *   L3: Group-based commitments, hash-based commitments
 *   L4: Security reduction to discrete logarithm / collision resistance
 *   L7: Applications to VSS, zero-knowledge proofs, auction protocols
 *
 * Reference: Pedersen (CRYPTO 1991), Goldreich Vol I §4
 * Courses: MIT 6.876, Stanford CS355
 */

#ifndef COMMITMENTS_H
#define COMMITMENTS_H

#include <stdlib.h>
#include <stdint.h>
#include "vss_types.h"
#include "finite_field.h"

/* ── Commitment Type Enumeration ───────────────────────────── */
typedef enum {
    COMMIT_TYPE_PEDERSEN = 0,
    COMMIT_TYPE_HASH = 1,
    COMMIT_TYPE_ELGAMAL = 2,
    COMMIT_TYPE_FUJISAKI_OKAMOTO = 3
} CommitmentType;

/* ── Simple Commitment (message + randomness) ───────────────── */
typedef struct {
    uint64_t commitment;
    uint64_t message;
    uint64_t randomness;
    uint64_t p;          /* 0 for hash-based */
    CommitmentType type;
} Commitment;

/* ── Pedersen Commitment operations ──────────────────────────── */
Commitment commit_pedersen_create(uint64_t message, uint64_t randomness,
                                   uint64_t g, uint64_t h, uint64_t p);
int        commit_pedersen_verify(const Commitment* commit);
int        commit_pedersen_open(const Commitment* commit,
                                  uint64_t* out_message);

/* ── Hash Commitment operations ──────────────────────────────── */
Commitment commit_hash_create(uint64_t message, uint64_t randomness);
int        commit_hash_verify(const Commitment* commit);
int        commit_hash_open(const Commitment* commit,
                             uint64_t* out_message);

/* ── ElGamal Commitment operations ───────────────────────────── */
Commitment commit_elgamal_create(uint64_t message, uint64_t randomness,
                                   uint64_t g, uint64_t h, uint64_t p);
int        commit_elgamal_verify(const Commitment* commit);
int        commit_elgamal_open(const Commitment* commit,
                                 uint64_t* out_message);

/* ── Generic Commitment API ──────────────────────────────────── */
Commitment commit_create(CommitmentType type, uint64_t message,
                          uint64_t randomness, uint64_t g,
                          uint64_t h, uint64_t p);
int        commit_verify(const Commitment* commit);
int        commit_open(const Commitment* commit,
                        uint64_t* out_message);
int        commit_is_hiding(const Commitment* commit);
int        commit_is_binding(const Commitment* commit);
void       commit_print(const Commitment* commit);

/* ── Batch Commitment Operations ─────────────────────────────── */
void  commit_batch_create(CommitmentType type,
                           const uint64_t* messages,
                           const uint64_t* randomnesses,
                           int count, uint64_t g, uint64_t h,
                           uint64_t p, Commitment* out);
int   commit_batch_verify(const Commitment* commits, int count);
int   commit_batch_open(const Commitment* commits, int count,
                          uint64_t* out_messages);

/* ── Homomorphic Properties ──────────────────────────────────── */
Commitment commit_add(const Commitment* a, const Commitment* b);
Commitment commit_scalar_mul(const Commitment* a, uint64_t scalar);
int        commit_has_homomorphic_property(CommitmentType type);

/* ── Fujisaki-Okamoto Integer Commitment (RSA group) ──────────── */
typedef struct {
    uint64_t n;           /* RSA modulus */
    uint64_t g;           /* base */
    uint64_t h;           /* base with unknown log */
    uint64_t commitment;
    uint64_t message;
    uint64_t randomness;
} FOCommitment;

FOCommitment commit_fo_create(uint64_t message, uint64_t randomness,
                                uint64_t n, uint64_t g, uint64_t h);
int          commit_fo_verify(const FOCommitment* commit);
int          commit_fo_open(const FOCommitment* commit,
                              uint64_t* out_message);

#endif /* COMMITMENTS_H */
