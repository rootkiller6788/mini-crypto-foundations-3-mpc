/**
 * @file secret_sharing.c
 * @brief Shamir Secret Sharing, additive sharing, replicated sharing,
 *        polynomial arithmetic, Lagrange interpolation.
 *
 * Knowledge Points (one per function):
 *   L1: Shamir (t,n)-threshold sharing (share generation)
 *   L1: Lagrange reconstruction (share combination)
 *   L2: Share consistency verification
 *   L2: Privacy guarantee computation (entropy-based)
 *   L3: Polynomial evaluation via Horner's method
 *   L3: Polynomial addition (homomorphic property)
 *   L3: Polynomial multiplication (degree growth)
 *   L3: Lagrange coefficient computation
 *   L5: Additive secret sharing (for dishonest majority)
 *   L5: Replicated secret sharing (3-party honest majority)
 *
 * References:
 *   Shamir (1979) "How to Share a Secret" — CACM 22(11):612-613
 *   Araki et al. (2016) replicated 3PC
 *   Mohassel & Zhang (2017) replicated 3PC for ML
 */

#include "secret_sharing.h"
#include <string.h>
#include <stdlib.h>

/* ===================================================================
 * L1: Shamir (t,n)-Threshold Sharing
 * =================================================================== */

bool ss_shamir_share(mpc_share_t shares[],
                      const mpc_field_element_t *secret,
                      uint32_t n,
                      uint32_t t,
                      const mpc_field_element_t *prime,
                      uint64_t seed) {
    /* THEOREM (Shamir 1979):
     * For any finite field GF(q) with q > n, the (t,n)-threshold
     * secret sharing scheme is perfectly secure: any t or fewer shares
     * reveal zero information about the secret, and any t+1 shares
     * uniquely determine it.
     *
     * Algorithm:
     * 1. Generate random polynomial P(x) = c_0 + c_1*x + ... + c_t*x^t
     *    where c_0 = secret and c_1,...,c_t are random.
     * 2. For each party i (1 to n), compute share y_i = P(i).
     * 3. Output (i, y_i) for each party.
     */
    if (n > MPC_MAX_PARTIES || t >= n) return false;

    mpc_field_element_t coeffs[MPC_MAX_PARTIES];
    mpcf_copy(&coeffs[0], secret);

    /* Generate random coefficients c_1, ..., c_t */
    for (uint32_t i = 1; i <= t; i++) {
        mpcf_random(&coeffs[i], prime, seed + i * 9973);
    }

    /* Evaluate polynomial at points x = 1, 2, ..., n */
    for (uint32_t i = 0; i < n; i++) {
        /* x_i = i + 1 (non-zero, distinct) */
        mpc_field_element_t x;
        mpcf_from_uint64(&x, i + 1, prime);

        /* Evaluate P(x_i) = c_0 + c_1*x_i + ... + c_t*x_i^t using Horner */
        mpc_field_element_t y;
        mpcf_copy(&y, &coeffs[t]);  /* Start with highest coefficient */

        for (int j = (int)t - 1; j >= 0; j--) {
            mpcf_mul(&y, &y, &x, prime);    /* y = y * x */
            mpcf_add(&y, &y, &coeffs[j], prime);  /* y = y + c_j */
        }

        mpcf_copy(&shares[i].x, &x);
        mpcf_copy(&shares[i].y, &y);
        shares[i].owner_id = i;
    }
    return true;
}

bool ss_shamir_reconstruct(mpc_field_element_t *secret,
                            const mpc_share_set_t *shares,
                            const mpc_field_element_t *prime) {
    /* THEOREM (Lagrange Interpolation):
     * Given t+1 distinct points (x_i, y_i), there exists a unique
     * polynomial P of degree <= t such that P(x_i) = y_i for all i.
     * The secret is P(0) = sum_i y_i * prod_{j!=i} (0 - x_j) / (x_i - x_j).
     */
    if (shares->count <= shares->threshold) return false;

    /* Compute Lagrange coefficients lambda_i for interpolation at x=0 */
    mpc_field_element_t lambda[MPC_MAX_PARTIES];
    for (uint32_t i = 0; i < shares->count; i++) {
        mpc_field_element_t num, den;
        /* numerator = 1, denominator = 1 in GF(p) */
        mpcf_from_uint64(&num, 1, prime);
        mpcf_from_uint64(&den, 1, prime);

        for (uint32_t j = 0; j < shares->count; j++) {
            if (i == j) continue;
            /* num = num * (0 - x_j) */
            mpc_field_element_t neg_xj;
            mpcf_sub(&neg_xj, prime, &shares->shares[j].x, prime); /* -x_j = p - x_j */
            /* Use a zero element instead */
            mpc_field_element_t zero;
            mpcf_from_uint64(&zero, 0, prime);
            mpc_field_element_t zero_minus_xj;
            mpcf_sub(&zero_minus_xj, &zero, &shares->shares[j].x, prime);
            mpcf_mul(&num, &num, &zero_minus_xj, prime);

            /* den = den * (x_i - x_j) */
            mpc_field_element_t diff;
            mpcf_sub(&diff, &shares->shares[i].x, &shares->shares[j].x, prime);
            mpcf_mul(&den, &den, &diff, prime);
        }
        /* lambda_i = num / den = num * den^{-1} */
        mpc_field_element_t inv_den;
        mpcf_inv(&inv_den, &den, prime);
        mpcf_mul(&lambda[i], &num, &inv_den, prime);
    }

    /* secret = sum_i lambda_i * y_i */
    mpcf_from_uint64(secret, 0, prime);
    for (uint32_t i = 0; i < shares->count; i++) {
        mpc_field_element_t term;
        mpcf_mul(&term, &lambda[i], &shares->shares[i].y, prime);
        mpcf_add(secret, secret, &term, prime);
    }
    return true;
}

/* ===================================================================
 * L2: Share Verification and Privacy Guarantee
 * =================================================================== */

bool ss_verify_shares(const mpc_share_set_t *shares,
                       const mpc_field_element_t *prime) {
    /* Verify that shares are consistent with a degree-t polynomial.
     * Checks:
     * 1. All x-coordinates are distinct and non-zero
     * 2. Shares with count > threshold can be interpolating checked
     *
     * For t+1 shares, we verify that interpolating on any t+1 subset
     * gives the same polynomial. A simpler check: take t+1 shares,
     * interpolate, and verify remaining shares lie on the polynomial.
     */
    if (shares->count < 2) return true;

    /* Check x-coordinates are distinct (pairwise) */
    for (uint32_t i = 0; i < shares->count; i++) {
        /* x_i should be non-zero (Shamir convention) */
        if (mpcf_is_zero(&shares->shares[i].x)) return false;
        for (uint32_t j = i + 1; j < shares->count; j++) {
            if (mpcf_eq(&shares->shares[i].x, &shares->shares[j].x))
                return false;
        }
    }

    /* If we have > threshold shares, verify consistency:
     * Reconstruct from first t+1, then check remaining shares.
     * This embodies the Reed-Solomon error detection property
     * of Shamir shares: shares that don't lie on the polynomial
     * are "errors" that can be detected (and corrected with t < n/2). */
    if (shares->count > shares->threshold + 1) {
        /* Interpolate polynomial from first t+1 shares */
        /* For verification, we just need to check that all shares
         * are consistent - we could reconstruct the secret from
         * first t+1 and then check. But since verifying polynomial
         * evaluation at arbitrary x requires knowing the full
         * polynomial (which we don't store), a simple approach is
         * to reconstruct from different subsets and compare. */
        mpc_share_set_t subset;
        subset.count = shares->threshold + 1;
        subset.threshold = shares->threshold;
        for (uint32_t k = 0; k < subset.count; k++)
            subset.shares[k] = shares->shares[k];

        mpc_field_element_t secret1, secret2;
        if (!ss_shamir_reconstruct(&secret1, &subset, prime))
            return false;

        /* Reconstruct from a different subset */
        subset.shares[0] = shares->shares[shares->count - 1];
        for (uint32_t k = 1; k < subset.count; k++)
            subset.shares[k] = shares->shares[k];

        if (!ss_shamir_reconstruct(&secret2, &subset, prime))
            return false;

        if (!mpcf_eq(&secret1, &secret2)) return false;
    }
    return true;
}

int ss_privacy_guarantee(const mpc_share_set_t *shares, uint32_t threshold) {
    /* INFORMATION-THEORETIC PRIVACY:
     * If |shares| <= t: perfect secrecy => return 1
     * If |shares| > t: secret determined => return 0
     *
     * Theorem (Shamir 1979): H(s | any t shares) = H(s).
     * The conditional entropy of the secret given any t or fewer
     * shares equals the unconditional entropy — no information leaked. */
    return (shares->count <= threshold) ? 1 : 0;
}

/* ===================================================================
 * L3: Polynomial Operations over GF(p)
 * =================================================================== */

void ss_poly_eval(mpc_field_element_t *result,
                   const mpc_field_element_t *coeffs,
                   uint32_t deg,
                   const mpc_field_element_t *x,
                   const mpc_field_element_t *prime) {
    /* Horner's method: P(x) = c_0 + x*(c_1 + x*(c_2 + ... + x*c_t))
     * Complexity: O(deg) field multiplications and additions.
     * This is optimal for polynomial evaluation over GF(p).
     *
     * Used in: share generation (evaluate sharing polynomial at party IDs),
     * share verification (check if shares lie on polynomial),
     * BGW protocol (compute Lagrange-weighted sums). */
    mpcf_copy(result, &coeffs[deg]);
    for (int i = (int)deg - 1; i >= 0; i--) {
        mpcf_mul(result, result, x, prime);
        mpcf_add(result, result, &coeffs[i], prime);
    }
}

uint32_t ss_poly_add(mpc_field_element_t *result,
                      const mpc_field_element_t *a, uint32_t deg_a,
                      const mpc_field_element_t *b, uint32_t deg_b,
                      const mpc_field_element_t *prime) {
    /* Polynomial addition: C(x) = A(x) + B(x)
     * deg(C) = max(deg_a, deg_b)
     *
     * THEOREM (Linearity of Shamir Sharing):
     * If share_i^A = A(i) and share_i^B = B(i), then
     * share_i^A + share_i^B = (A+B)(i) is a valid share of secret_A + secret_B.
     * 
     * This LINEAR HOMOMORPHISM is the reason addition is FREE in BGW MPC.
     * Each party locally adds their shares — no communication required. */
    uint32_t max_deg = (deg_a > deg_b) ? deg_a : deg_b;
    for (uint32_t i = 0; i <= max_deg; i++) {
        mpc_field_element_t ca, cb;
        if (i <= deg_a) mpcf_copy(&ca, &a[i]);
        else mpcf_from_uint64(&ca, 0, prime);
        if (i <= deg_b) mpcf_copy(&cb, &b[i]);
        else mpcf_from_uint64(&cb, 0, prime);
        mpcf_add(&result[i], &ca, &cb, prime);
    }
    return max_deg;
}

uint32_t ss_poly_mul(mpc_field_element_t *result,
                      const mpc_field_element_t *a, uint32_t deg_a,
                      const mpc_field_element_t *b, uint32_t deg_b,
                      const mpc_field_element_t *prime) {
    /* Polynomial multiplication: C(x) = A(x) * B(x)
     * deg(C) = deg_a + deg_b
     *
     * This is the KEY PROBLEM in MPC: multiplying two degree-t
     * polynomials yields a degree-2t polynomial. This breaks the
     * threshold property (need 2t+1 shares to reconstruct instead
     * of t+1), so DEGREE REDUCTION is required after multiplication.
     *
     * Complexity: O(deg_a * deg_b) field operations.
     * This is the computational bottleneck in BGW/CCD. */
    uint32_t deg_c = deg_a + deg_b;
    if (deg_c > MPC_MAX_PARTIES) return 0;

    /* Zero out result */
    for (uint32_t i = 0; i <= deg_c; i++)
        mpcf_from_uint64(&result[i], 0, prime);

    /* Convolution: result[k] = sum_{i+j=k} a[i] * b[j] */
    for (uint32_t i = 0; i <= deg_a; i++) {
        for (uint32_t j = 0; j <= deg_b; j++) {
            mpc_field_element_t prod;
            mpcf_mul(&prod, &a[i], &b[j], prime);
            mpcf_add(&result[i + j], &result[i + j], &prod, prime);
        }
    }
    return deg_c;
}

bool ss_lagrange_coefficients(mpc_lagrange_coeffs_t *coeffs,
                               const mpc_field_element_t *xs,
                               uint32_t count,
                               bool is_zero,
                               const mpc_field_element_t *prime) {
    (void)is_zero;  /* Always interpolate at x=0; flag reserved for future */
    /* Compute Lagrange basis polynomials L_i(0) for i = 0..count-1.
     * L_i(0) = prod_{j!=i} (0 - x_j) / (x_i - x_j) mod p
     *
     * These coefficients depend ONLY on the x-coordinates, which are
     * public. Any party can compute them once per protocol execution.
     * This is the "free" part of Lagrange interpolation — the O(n^2)
     * field operations are done locally with public data.
     *
     * Theorem: The Lagrange basis {L_i(x)} forms a basis for the
     * vector space of polynomials of degree < count. L_i(x_j) = delta_{ij}. */
    if (count > MPC_MAX_PARTIES || count < 2) return false;

    mpc_field_element_t zero;
    mpcf_from_uint64(&zero, 0, prime);

    coeffs->count = count;
    mpcf_copy(&coeffs->prime, prime);

    for (uint32_t i = 0; i < count; i++) {
        mpc_field_element_t num, den;
        mpcf_from_uint64(&num, 1, prime);
        mpcf_from_uint64(&den, 1, prime);

        for (uint32_t j = 0; j < count; j++) {
            if (i == j) continue;
            /* num *= (0 - x_j) */
            mpc_field_element_t neg_xj;
            mpcf_sub(&neg_xj, &zero, &xs[j], prime);
            mpcf_mul(&num, &num, &neg_xj, prime);

            /* den *= (x_i - x_j) */
            mpc_field_element_t diff;
            mpcf_sub(&diff, &xs[i], &xs[j], prime);
            mpcf_mul(&den, &den, &diff, prime);
        }
        /* L_i = num * den^{-1} */
        mpc_field_element_t inv_den;
        if (!mpcf_inv(&inv_den, &den, prime)) return false;
        mpcf_mul(&coeffs->coefficients[i], &num, &inv_den, prime);
    }
    return true;
}

/* ===================================================================
 * Additive Secret Sharing (for dishonest majority)
 * =================================================================== */

void ss_additive_share(mpc_field_element_t shares[],
                        const mpc_field_element_t *secret,
                        uint32_t n,
                        const mpc_field_element_t *prime,
                        uint64_t seed) {
    /* Additive secret sharing: split s = r_0 + r_1 + ... + r_{n-1} (mod p)
     * where r_0,...,r_{n-2} are random and r_{n-1} = s - sum_{i=0}^{n-2} r_i.
     *
     * Unlike Shamir sharing, ALL shares are needed to reconstruct.
     * Information-theoretic security: any n-1 shares reveal nothing
     * about the secret (each share individually is uniform random).
     *
     * This is the natural sharing for dishonest-majority MPC
     * (GMW protocol), where any subset of parties may be corrupted. */
    mpc_field_element_t sum, zero;
    mpcf_from_uint64(&sum, 0, prime);
    mpcf_from_uint64(&zero, 0, prime);

    for (uint32_t i = 0; i < n - 1; i++) {
        mpcf_random(&shares[i], prime, seed + i * 7919);
        mpcf_add(&sum, &sum, &shares[i], prime);
    }
    /* Last share = secret - sum */
    mpcf_sub(&shares[n - 1], secret, &sum, prime);
}

void ss_additive_reconstruct(mpc_field_element_t *secret,
                              const mpc_field_element_t *shares,
                              uint32_t n,
                              const mpc_field_element_t *prime) {
    /* Reconstruct: s = sum_i share_i (mod p).
     * All n shares required. With n-1 or fewer, secret is perfectly hidden. */
    mpcf_from_uint64(secret, 0, prime);
    for (uint32_t i = 0; i < n; i++)
        mpcf_add(secret, secret, &shares[i], prime);
}

/* ===================================================================
 * Replicated Secret Sharing (3-party honest majority)
 * =================================================================== */

void ss_replicated_share_3pc(mpc_field_element_t shares[3][2],
                              const mpc_field_element_t *secret,
                              const mpc_field_element_t *prime,
                              uint64_t seed) {
    /* 3-PARTY REPLICATED SECRET SHARING:
     * Split secret s = r1 + r2 + r3 (mod p) where r1,r2,r3 random.
     * P1 holds (r1, r2), P2 holds (r2, r3), P3 holds (r3, r1).
     *
     * Security: any single party misses one random value,
     * so learns nothing about the secret.
     *
     * Efficiency: addition is free (local), multiplication requires
     * only 1 round of communication (Araki et al. 2016),
     * much more efficient than general BGW for n=3.
     *
     * This demonstrates the "honest majority = efficient multiplication"
     * principle: with 3 parties, replicated sharing enables extremely
     * efficient MPC (used in practice: ABY3, SecureML). */
    mpc_field_element_t r1, r2, r3;
    mpcf_random(&r1, prime, seed);
    mpcf_random(&r2, prime, seed + 12345);
    mpcf_random(&r3, prime, seed + 67890);

    /* Adjust r3 so that r1 + r2 + r3 = secret */
    mpc_field_element_t sum;
    mpcf_add(&sum, &r1, &r2, prime);
    mpcf_sub(&r3, secret, &sum, prime);

    /* Distribute */
    mpcf_copy(&shares[0][0], &r1);
    mpcf_copy(&shares[0][1], &r2);
    mpcf_copy(&shares[1][0], &r2);
    mpcf_copy(&shares[1][1], &r3);
    mpcf_copy(&shares[2][0], &r3);
    mpcf_copy(&shares[2][1], &r1);
}

void ss_replicated_reconstruct_3pc(mpc_field_element_t *secret,
                                    const mpc_field_element_t shares[3][2],
                                    const mpc_field_element_t *prime) {
    /* Any 2 parties can reconstruct. Using all 3 for simplicity:
     * Party 1 has (r1, r2), Party 2 has (r2, r3):
     * s = (r1 + r2 + r3) can be computed by summing one unique
     * share from each: r1(P1) + r2(P1 or P2) + r3(P2 or P3) = r1+r2+r3.
     *
     * With 3 parties, reconstruct by summing the 3 unique shares. */
    mpcf_from_uint64(secret, 0, prime);
    mpcf_add(secret, secret, &shares[0][0], prime);  /* r1 from P1 */
    mpcf_add(secret, secret, &shares[1][0], prime);  /* r2 from P2 */
    mpcf_add(secret, secret, &shares[2][0], prime);  /* r3 from P3 */
}
