/*
 * shamir.h -- Shamir's (t,n)-Threshold Secret Sharing Scheme
 *
 * L1 Definitions:
 *   Secret Sharing: A method to distribute a secret S among n participants
 *   such that any t participants can reconstruct S, but any t-1 cannot.
 *
 *   - Dealer: The entity that creates and distributes shares.
 *   - Participant (shareholder): Entity receiving a share.
 *   - Share: A point (x_i, y_i) on the secret polynomial.
 *   - Threshold (t): Minimum number of shares needed for reconstruction.
 *   - Access Structure: The collection of qualified subsets.
 *   - Qualified Set: Any subset of >= t participants.
 *   - Forbidden Set: Any subset of < t participants.
 *   - Perfect Secrecy: t-1 shares reveal zero information about the secret.
 *
 * L2 Core Concepts:
 *   Shamir's scheme uses polynomial interpolation over a finite field:
 *   - Dealer picks random polynomial f(x) of degree t-1 with f(0)=secret.
 *   - Share i is (i, f(i)) for i = 1, 2, ..., n.
 *   - Any t shares determine f(x) uniquely via Lagrange interpolation.
 *   - f(0) recovers the secret.
 *
 * L4 Fundamental Theorem (Shamir 1979):
 *   Shamir's scheme achieves perfect information-theoretic security:
 *   For any secret s, and any set of t-1 shares, the conditional
 *   distribution of the missing share is uniform over GF(p).
 *
 * Reference:
 *   Shamir, A. "How to Share a Secret." CACM 22(11):612-613, 1979.
 *   Blakley, G.R. "Safeguarding Cryptographic Keys." NCC 48:313-317, 1979.
 *
 * Courses: MIT 6.876 (Advanced Cryptography), Stanford CS355 (MPC),
 *          CMU 15-855, Princeton COS 551, ETH 263-4650
 */

#ifndef SHAMIR_H
#define SHAMIR_H

#include "gf_poly.h"

/* ================================================================
 * Core Types
 * ================================================================ */

/* A single share: the pair (x, y) on the secret polynomial.
 * In standard Shamir, x = participant index (1..n).
 * y = f(x) = the share value.
 */
typedef struct {
    GFElem x;          /* Evaluation point (participant ID) */
    GFElem y;          /* Share value = f(x) */
} Share;

/* Parameters for a Shamir secret sharing scheme instance */
typedef struct {
    int     threshold;  /* t: minimum shares for reconstruction */
    int     n_shares;   /* n: total number of shares */
    GFPrime prime;      /* p: the prime modulus (field size) */
    bool    is_set_up;  /* whether parameters have been validated */
} ShamirParams;

/* ================================================================
 * Parameter Setup & Validation
 * ================================================================ */

/* Initialize Shamir parameters.
 * Validates: 1 <= t <= n < p, p is prime, p < 2^32.
 * Returns GF_OK on success, error code otherwise.
 */
GFError shamir_params_init(ShamirParams* params, int threshold,
                           int n_shares, GFPrime prime);

/* Get the number of bits of security provided by this scheme.
 * For perfect secrecy, this is floor(log2(p)).
 */
int shamir_security_bits(const ShamirParams* params);

/* Get the maximum secret value allowed (p-1) */
GFElem shamir_max_secret(const ShamirParams* params);

/* ================================================================
 * Deal Phase -- Share Generation
 *
 * The dealer:
 *   1. Constructs random polynomial f(x) = s + a_1*x + ... + a_{t-1}*x^{t-1}
 *   2. Evaluates f at points 1, 2, ..., n
 *   3. Distributes share (i, f(i)) to participant i
 * ================================================================ */

/* Generate n shares of secret S using (t,n)-threshold Shamir scheme.
 * The secret is the constant term of the polynomial.
 * Evaluation points are 1, 2, ..., n.
 * Complexity: O(n*t) -- n evaluations of degree t-1 polynomial.
 * Returns dynamically allocated array of n Shares. Caller must free().
 */
Share* shamir_deal(const ShamirParams* params, GFElem secret);

/* Deal with explicit evaluation points (not necessarily 1..n).
 * xs[i] must be distinct and non-zero.
 */
Share* shamir_deal_with_points(const ShamirParams* params, GFElem secret,
                                const GFElem* xs);

/* Deal multiple secrets simultaneously by packing them into a single
 * polynomial of higher degree. Each secret is a coefficient.
 * For k secrets and threshold t, the polynomial has degree t+k-1.
 * This is "packed secret sharing" (Franklin & Yung 1992).
 */
Share* shamir_deal_packed(const ShamirParams* params, const GFElem* secrets,
                           int k);

/* ================================================================
 * Reconstruction Phase -- Secret Recovery
 *
 * t participants combine their shares to recover the secret.
 * Uses Lagrange interpolation to reconstruct f(0).
 * ================================================================ */

/* Reconstruct secret from exactly t shares using Lagrange interpolation.
 * shares array must contain exactly threshold elements.
 * Complexity: O(t^2) naive Lagrange.
 * Returns: the recovered secret f(0).
 */
GFElem shamir_reconstruct(const ShamirParams* params, const Share* shares);

/* Reconstruct secret from >= t shares using the first t shares.
 * Checks that all shares are consistent (lie on same polynomial)
 * and returns 0 with warning if inconsistency is detected.
 */
GFElem shamir_reconstruct_robust(const ShamirParams* params,
                                  const Share* shares, int n_shares_provided);

/* Reconstruct the full polynomial from t shares.
 * Returns f(x) = a_0 + a_1*x + ... + a_{t-1}*x^{t-1}.
 */
GFPoly* shamir_reconstruct_poly(const ShamirParams* params,
                                 const Share* shares);

/* ================================================================
 * Share Verification
 * ================================================================ */

/* Verify that all shares lie on the same polynomial of degree < t.
 * Reconstructs polynomial from first t shares and checks all others.
 * Returns true if all shares are consistent.
 */
bool shamir_verify_shares(const ShamirParams* params,
                           const Share* shares, int n_shares);

/* ================================================================
 * Lagrange Interpolation (Exported for Advanced Use)
 * ================================================================ */

/* Compute Lagrange coefficient L_j(0) for share j.
 * L_j(0) = product_{k != j} x_k / (x_k - x_j)
 * Complexity: O(t^2).
 */
GFElem shamir_lagrange_coeff_0(const GFElem* xs, int t, int j, GFPrime p);

/* Reconstruct secret using precomputed Lagrange coefficients.
 * More efficient for multi-round MPC protocols.
 */
GFElem shamir_reconstruct_with_coeffs(const Share* shares, int t, GFPrime p,
                                       const GFElem* lagrange_coeffs);

/* Precompute all Lagrange coefficients L_j(0) for evaluation points xs. */
GFElem* shamir_precompute_lagrange_coeffs(const GFElem* xs, int t, GFPrime p);

/* ================================================================
 * Information-Theoretic Security Analysis
 * ================================================================ */

/* Demonstrate that t-1 shares reveal no information about the secret.
 * Given t-1 shares (x_i, y_i), for any possible secret s',
 * there exists a unique polynomial of degree t-1 with f(0)=s'
 * passing through the t-1 given points.
 *
 * This computes the unique missing share value needed to make the
 * full set consistent with secret candidate s'. Used to prove perfect
 * secrecy: all secret values are equally likely.
 */
GFElem shamir_find_missing_share(const ShamirParams* params,
                                  const Share* partial_shares,
                                  int n_partial, GFElem secret_candidate,
                                  GFElem x_missing);

/* ================================================================
 * Share Size Analysis
 *
 * Theorem (Karnin-Greene-Hellman 1983):
 * In any perfect secret sharing scheme, each share must be at least
 * as large as the secret. Shamir achieves optimal: |share| = |secret|.
 * ================================================================ */

/* Get share size in bits */
int shamir_share_size_bits(const ShamirParams* params);

/* Verify the KGH lower bound */
bool shamir_verify_kgh_bound(const ShamirParams* params);

/* ================================================================
 * Dynamic Operations
 * ================================================================ */

/* Add a new participant without changing the secret or existing shares. */
Share shamir_add_participant(const ShamirParams* params,
                              const GFPoly* secret_poly, GFElem new_id);

/* Remove a participant by updating the share count. */
void shamir_remove_participant(ShamirParams* params);

/* Increase the threshold from t_old to t_new (t_new > t_old).
 * Re-deals the same secret with a higher-degree polynomial.
 */
Share* shamir_increase_threshold(const ShamirParams* old_params,
                                  const ShamirParams* new_params,
                                  GFElem secret, GFElem* existing_xs);

/* ================================================================
 * Error Detection & Correction (Reed-Solomon Decoding)
 *
 * Shamir shares form a Reed-Solomon codeword. With extra shares
 * beyond the threshold, we can detect and correct errors.
 * With e errors and s shares (s >= t + 2e), all e errors are correctable.
 * ================================================================ */

/* Berlekamp-Welch decoder for Shamir shares.
 * Given s shares (s >= t + 2e), where up to e shares may be incorrect,
 * recover the correct shares.
 *
 * Reference: Berlekamp & Welch (1986), Gemmell & Sudan (1992)
 */
Share* shamir_correct_errors(const ShamirParams* params,
                              const Share* shares, int n_shares,
                              int max_errors, int* n_corrected);

/* ================================================================
 * Printing & Debugging
 * ================================================================ */

void shamir_print_shares(const Share* shares, int n);
void shamir_print_params(const ShamirParams* params);

#endif /* SHAMIR_H */
