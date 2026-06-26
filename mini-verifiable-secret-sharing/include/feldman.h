/*
 * feldman.h — Feldman Verifiable Secret Sharing (1987)
 *
 * A VSS scheme that extends Shamir's secret sharing with publicly
 * verifiable commitments. The dealer publishes commitments to the
 * polynomial coefficients, enabling each participant to verify their
 * share without interacting with other participants.
 *
 * Protocol:
 *   1. Dealer chooses f(x) = s + a_1*x + ... + a_{t-1}*x^{t-1} mod q
 *   2. Dealer publishes C_j = g^{a_j} mod p for j=0..t-1
 *   3. Share for party i: s_i = f(i) mod q
 *   4. Verification check: g^{s_i} ≡ ∏_{j=0}^{t-1} (C_j)^{i^j} (mod p)
 *
 * Security:
 *   - Computational privacy: under the Discrete Logarithm assumption
 *   - Perfect correctness: honest dealer always passes verification
 *   - Binding: dealer is committed to a unique polynomial
 *
 * Knowledge coverage:
 *   L1: Verifiable secret sharing, commitment, public verification
 *   L2: Computational vs information-theoretic privacy
 *   L4: Feldman VSS correctness & binding properties
 *   L5: DL-based commitment verification algorithm
 *
 * Reference: Feldman, "A Practical Scheme for Non-interactive
 *   Verifiable Secret Sharing", FOCS 1987
 * Courses: MIT 6.876, Stanford CS355, CMU 15-855
 */

#ifndef FELDMAN_H
#define FELDMAN_H

#include <stdlib.h>
#include <stdint.h>
#include "vss_types.h"
#include "finite_field.h"
#include "polynomial.h"

/* ── Parameter Setup ───────────────────────────────────────── */
FeldmanParams feldman_params_create(uint64_t p, uint64_t q, uint64_t g);
int           feldman_params_validate(const FeldmanParams* params);
void          feldman_params_print(const FeldmanParams* params);

/* ── Default parameter sets for common sizes ───────────────── */
FeldmanParams feldman_params_default_64(void);
FeldmanParams feldman_params_default_128(void);
FeldmanParams feldman_params_default_example(void);

/* ── Commitment Operations ─────────────────────────────────── */
FeldmanCommit feldman_commit_create(int threshold,
                                     const FeldmanParams* params);
void          feldman_commit_free(FeldmanCommit* commit);
VSSError      feldman_commit_compute(const GFPolynomial* poly,
                                      const FeldmanParams* params,
                                      FeldmanCommit* out_commit);
uint64_t      feldman_commit_get(const FeldmanCommit* commit, int j);
void          feldman_commit_print(const FeldmanCommit* commit);

/* ── Scheme Management ──────────────────────────────────────── */
FeldmanScheme* feldman_create(int threshold, int n_parties,
                               const FeldmanParams* params);
void           feldman_free(FeldmanScheme* scheme);

/* ── Share Distribution ────────────────────────────────────── */
VSSError feldman_distribute(FeldmanScheme* scheme, uint64_t secret);
VSSError feldman_distribute_with_poly(FeldmanScheme* scheme,
                                        const GFPolynomial* poly);
VSSError feldman_get_share(const FeldmanScheme* scheme, int index,
                             FeldmanShare* out_share);
VSSError feldman_get_all_shares(const FeldmanScheme* scheme,
                                 FeldmanShare* out_shares,
                                 int max_shares);

/* ── Share Verification ────────────────────────────────────── */
int      feldman_verify_share(const FeldmanCommit* commit,
                               const FeldmanShare* share);
int      feldman_verify_all_shares(const FeldmanScheme* scheme);
int      feldman_verify_batch(const FeldmanCommit* commit,
                               const FeldmanShare* shares,
                               int share_count,
                               int* results);

/* ── Complaint and Dispute Resolution ──────────────────────── */
VSSError feldman_complain(const FeldmanScheme* scheme,
                            int participant_id,
                            char* reason, int reason_len);
VSSError feldman_resolve_complaint(const FeldmanScheme* scheme,
                                     int participant_id,
                                     FeldmanShare* correct_share);

/* ── Reconstruction ────────────────────────────────────────── */
VSSError feldman_reconstruct(const FeldmanShare* shares,
                               int share_count,
                               int threshold,
                               const FeldmanParams* params,
                               uint64_t* out_secret);
VSSError feldman_reconstruct_with_commit(const FeldmanShare* shares,
                                            int share_count,
                                            int threshold,
                                            const FeldmanCommit* commit,
                                            uint64_t* out_secret);

/* ── Honest Dealer Proofs ─────────────────────────────────── */
int      feldman_prove_correct_sharing(const FeldmanScheme* scheme);
int      feldman_verify_correct_sharing(const FeldmanCommit* commit,
                                          uint64_t secret_g,
                                          const FeldmanShare* shares,
                                          int share_count,
                                          int threshold);

/* ── Security Properties ───────────────────────────────────── */
int      feldman_is_computationally_private(int threshold);
double   feldman_security_level_bits(const FeldmanParams* params);
int      feldman_binding_strength(const FeldmanParams* params);

/* ── Serialization ─────────────────────────────────────────── */
int      feldman_commit_serialize(const FeldmanCommit* commit,
                                   uint64_t* buffer, int buf_len);
int      feldman_commit_deserialize(const uint64_t* buffer,
                                     int buf_len,
                                     FeldmanCommit* commit,
                                     const FeldmanParams* params);

/* ── Utility ────────────────────────────────────────────────── */
void     feldman_share_print(const FeldmanShare* share);
void     feldman_scheme_print(const FeldmanScheme* scheme);

#endif /* FELDMAN_H */
