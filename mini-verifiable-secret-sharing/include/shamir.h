/*
 * shamir.h — Shamir's Secret Sharing Scheme (1979)
 *
 * The foundational t-out-of-n threshold secret sharing scheme based on
 * polynomial interpolation over a finite field.
 *
 * Sharing:
 *   Given secret s, choose random polynomial f(x) = s + a_1*x + ... + a_{t-1}*x^{t-1}
 *   Share i: (i, f(i) mod p) for i = 1..n
 *
 * Reconstruction:
 *   Given any t shares, use Lagrange interpolation to compute f(0) = s
 *
 * Security properties:
 *   - Perfect secrecy: t-1 or fewer shares reveal no information about s
 *   - Perfect correctness: any t shares uniquely determine s
 *
 * Knowledge coverage:
 *   L1: Secret sharing, share, threshold, dealer, participant
 *   L2: t-out-of-n threshold, perfect secrecy, information-theoretic security
 *   L4: Lagrange interpolation theorem applied to secret recovery
 *   L6: Secret sharing as canonical cryptographic primitive
 *
 * Reference: Shamir, "How to Share a Secret", CACM 22(11), 1979
 * Courses: MIT 6.875, Stanford CS355, Berkeley CS276, Princeton COS 551
 */

#ifndef SHAMIR_H
#define SHAMIR_H

#include <stdlib.h>
#include <stdint.h>
#include "vss_types.h"
#include "polynomial.h"
#include "finite_field.h"

/* ── Scheme Creation ───────────────────────────────────────── */
ShamirScheme* shamir_create(int threshold, int n_parties, uint64_t p);
void          shamir_free(ShamirScheme* scheme);

/* ── Share Distribution ────────────────────────────────────── */
VSSError shamir_share(ShamirScheme* scheme, uint64_t secret);
VSSError shamir_share_with_poly(ShamirScheme* scheme,
                                 const GFPolynomial* poly);
VSSError shamir_get_share(const ShamirScheme* scheme, int index,
                            ShamirShare* out_share);
VSSError shamir_get_all_shares(const ShamirScheme* scheme,
                                ShamirShare* out_shares,
                                int max_shares);

/* ── Secret Reconstruction ──────────────────────────────────── */
VSSError shamir_reconstruct(const ShamirShare* shares,
                              int share_count,
                              uint64_t p,
                              uint64_t* out_secret);
VSSError shamir_reconstruct_threshold(const ShamirShare* shares,
                                        int share_count,
                                        int threshold,
                                        uint64_t p,
                                        uint64_t* out_secret);
VSSError shamir_reconstruct_with_result(const ShamirShare* shares,
                                           int share_count,
                                           int threshold,
                                           uint64_t p,
                                           VSSReconstruction* result);

/* ── Share Verification (basic consistency check) ──────────── */
int      shamir_verify_shares(const ShamirShare* shares,
                               int share_count,
                               int threshold, uint64_t p);
int      shamir_check_share_consistency(const ShamirShare* a,
                                         const ShamirShare* b);

/* ── Partial Reconstruction (homomorphic property) ─────────── */
VSSError shamir_add_shares(const ShamirShare* a, const ShamirShare* b,
                             ShamirShare* out);
VSSError shamir_scalar_mul_share(const ShamirShare* a,
                                   uint64_t scalar,
                                   ShamirShare* out);

/* ── Information-theoretic properties ──────────────────────── */
double   shamir_entropy_per_share(int threshold, uint64_t p);
int      shamir_is_perfectly_secure(int threshold, int known_shares);
uint64_t shamir_max_secret_size(uint64_t p);

/* ── Adversarial robustness ────────────────────────────────── */
int      shamir_min_shares_for_secrecy(int threshold);
int      shamir_min_shares_for_reconstruction(int threshold);
int      shamir_max_corrupted_threshold(int n, int threshold);

/* ── Utility ────────────────────────────────────────────────── */
void     shamir_print_share(const ShamirShare* share);
void     shamir_print_scheme(const ShamirScheme* scheme);
int      shamir_share_eq(const ShamirShare* a, const ShamirShare* b);

#endif /* SHAMIR_H */
