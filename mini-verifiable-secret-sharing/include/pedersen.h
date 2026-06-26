/*
 * pedersen.h — Pedersen Verifiable Secret Sharing (1991)
 *
 * A VSS scheme that achieves information-theoretic privacy (unlike
 * Feldman VSS which is only computationally private). Uses Pedersen
 * commitments which are perfectly hiding and computationally binding
 * under the discrete logarithm assumption.
 *
 * Protocol:
 *   1. Dealer chooses two random polynomials:
 *      f(x) = s + a_1*x + ... + a_{t-1}*x^{t-1}
 *      f'(x) = r + b_1*x + ... + b_{t-1}*x^{t-1}
 *   2. Dealer publishes C_j = g^{a_j} * h^{b_j} mod p for j=0..t-1
 *   3. Shares: party i receives (s_i = f(i), r_i = f'(i))
 *   4. Verification: g^{s_i} * h^{r_i} ≡ ∏_{j=0}^{t-1} (C_j)^{i^j} (mod p)
 *
 * Security properties:
 *   - Perfect (information-theoretic) privacy: commitments reveal nothing
 *     about the secret
 *   - Computational binding: under DL, dealer cannot open differently
 *   - Same correctness guarantees as Feldman
 *
 * Knowledge coverage:
 *   L1: Pedersen commitment, perfect hiding, computational binding
 *   L2: Information-theoretic vs computational privacy contrast with Feldman
 *   L4: Pedersen VSS formal security proof
 *   L5: Two-polynomial commitment scheme
 *
 * Reference: Pedersen, "Non-Interactive and Information-Theoretic
 *   Secure Verifiable Secret Sharing", CRYPTO 1991
 * Courses: MIT 6.876, Stanford CS355, ETH 263-4650
 */

#ifndef PEDERSEN_H
#define PEDERSEN_H

#include <stdlib.h>
#include <stdint.h>
#include "vss_types.h"
#include "finite_field.h"
#include "polynomial.h"

/* ── Parameter Setup ───────────────────────────────────────── */
PedersenParams pedersen_params_create(uint64_t p, uint64_t q,
                                       uint64_t g, uint64_t h);
int            pedersen_params_validate(const PedersenParams* params);
void           pedersen_params_print(const PedersenParams* params);

PedersenParams pedersen_params_default_64(void);
PedersenParams pedersen_params_default_example(void);

/* ── Commitment Operations ─────────────────────────────────── */
PedersenCommit pedersen_commit_create(int threshold,
                                       const PedersenParams* params);
void           pedersen_commit_free(PedersenCommit* commit);
VSSError       pedersen_commit_compute(const GFPolynomial* secret_poly,
                                         const GFPolynomial* random_poly,
                                         const PedersenParams* params,
                                         PedersenCommit* out_commit);
uint64_t       pedersen_commit_get(const PedersenCommit* commit, int j);
void           pedersen_commit_print(const PedersenCommit* commit);

/* ── Single Pedersen Commitment (for separate use) ──────────── */
uint64_t pedersen_commit_single(uint64_t message, uint64_t randomness,
                                  const PedersenParams* params);
int      pedersen_open_single(uint64_t commitment,
                                uint64_t message, uint64_t randomness,
                                const PedersenParams* params);

/* ── Scheme Management ──────────────────────────────────────── */
PedersenScheme* pedersen_create(int threshold, int n_parties,
                                  const PedersenParams* params);
void            pedersen_free(PedersenScheme* scheme);

/* ── Share Distribution ────────────────────────────────────── */
VSSError pedersen_distribute(PedersenScheme* scheme, uint64_t secret);
VSSError pedersen_distribute_with_polys(PedersenScheme* scheme,
                                           const GFPolynomial* secret_poly,
                                           const GFPolynomial* random_poly);
VSSError pedersen_get_share(const PedersenScheme* scheme, int index,
                              PedersenShare* out_share);
VSSError pedersen_get_all_shares(const PedersenScheme* scheme,
                                  PedersenShare* out_shares,
                                  int max_shares);

/* ── Share Verification ────────────────────────────────────── */
int      pedersen_verify_share(const PedersenCommit* commit,
                                const PedersenShare* share,
                                const PedersenParams* params);
int      pedersen_verify_all_shares(const PedersenScheme* scheme);
int      pedersen_verify_batch(const PedersenCommit* commit,
                                const PedersenShare* shares,
                                int share_count,
                                const PedersenParams* params,
                                int* results);

/* ── Complaints and Dispute Resolution ─────────────────────── */
VSSError pedersen_complain(const PedersenScheme* scheme,
                             int participant_id,
                             char* reason, int reason_len);
VSSError pedersen_resolve_complaint(const PedersenScheme* scheme,
                                      int participant_id,
                                      PedersenShare* correct_share);

/* ── Reconstruction ────────────────────────────────────────── */
VSSError pedersen_reconstruct(const PedersenShare* shares,
                                int share_count, int threshold,
                                const PedersenParams* params,
                                uint64_t* out_secret);
VSSError pedersen_reconstruct_with_commit(const PedersenShare* shares,
                                             int share_count,
                                             int threshold,
                                             const PedersenCommit* commit,
                                             uint64_t* out_secret);
VSSError pedersen_reconstruct_randomness(const PedersenShare* shares,
                                            int share_count,
                                            int threshold,
                                            uint64_t* out_randomness);

/* ── Security Properties ───────────────────────────────────── */
int      pedersen_is_perfectly_hiding(const PedersenParams* params);
int      pedersen_is_computationally_binding(void);
double   pedersen_security_level_bits(const PedersenParams* params);

/* ── Comparison with Feldman ───────────────────────────────── */
typedef enum {
    VSS_COMPARE_FELDMAN_MORE_EFFICIENT,
    VSS_COMPARE_PEDERSEN_MORE_PRIVATE,
    VSS_COMPARE_EQUAL_LEVEL
} VSSComparisonResult;

VSSComparisonResult pedersen_compare_feldman(int threshold,
                                               int n_parties);
void pedersen_print_comparison(void);

/* ── Serialization ─────────────────────────────────────────── */
int pedersen_commit_serialize(const PedersenCommit* commit,
                                uint64_t* buffer, int buf_len);
int pedersen_commit_deserialize(const uint64_t* buffer, int buf_len,
                                  PedersenCommit* commit,
                                  const PedersenParams* params);

/* ── Utility ────────────────────────────────────────────────── */
void pedersen_share_print(const PedersenShare* share);
void pedersen_scheme_print(const PedersenScheme* scheme);

#endif /* PEDERSEN_H */
