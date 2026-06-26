/*
 * secret_sharing.h — Secret Sharing Schemes for MPC
 *
 * L1 Definitions:
 *   - (t,n)-threshold secret sharing: a secret s is split into n shares
 *     such that any t shares can reconstruct s, but t-1 reveal nothing.
 *   - Shamir Secret Sharing (1979): based on polynomial interpolation
 *     over a finite field GF(p).
 *   - Additive Secret Sharing: s = s_1 ⊕ s_2 ⊕ ... ⊕ s_n (or + mod p)
 *
 * L3 Mathematical Structures:
 *   - GF(p) finite field with prime p
 *   - Polynomial ring over GF(p): f(x) = a_0 + a_1*x + ... + a_{t-1}*x^{t-1}
 *   - Lagrange interpolation for reconstruction
 *   - Share: (x_i, y_i) where y_i = f(x_i)
 *
 * L4 Fundamental Theorems:
 *   - Shamir's Theorem: (t,n)-threshold scheme is information-theoretically
 *     secure for t-1 colluding parties.
 *   - Linear Secret Sharing: Any linear function can be computed on shares
 *     without reconstruction (homomorphic property).
 *
 * Reference:
 *   Shamir, "How to Share a Secret", CACM 1979
 *   Blakley, "Safeguarding Cryptographic Keys", AFIPS 1979
 *   Cramer, Damgård, Nielsen, "Secure Multiparty Computation and Secret
 *     Sharing", Cambridge 2015 (CDN book)
 *
 * Courses: MIT 6.876, Stanford CS355, Berkeley CS276, CMU 15-455/855
 */

#ifndef SECRET_SHARING_H
#define SECRET_SHARING_H

#include <stdlib.h>
#include <stdint.h>

/* ── Finite Field Parameters ─────────────────────────────────── */

/* Default prime modulus for Shamir (128-bit security level) */
#define SSS_DEFAULT_PRIME  2147483647  /* 2^31 - 1, a Mersenne prime */

/* ── Share Structure ──────────────────────────────────────────── */
typedef struct {
    int    index;          /* x-coordinate (party index, 1..n) */
    long long value;       /* y-coordinate = f(index), mod p */
} SSS_Share;

/* ── Share Batch (for sharing multiple secrets) ──────────────── */
typedef struct {
    SSS_Share *shares;     /* array of n shares */
    int        n_shares;   /* number of shares = n */
    long long  prime;      /* modulus p */
} SSS_ShareBatch;

/* ── Shamir Secret Sharing ───────────────────────────────────── */

/*
 * Generate shares of a secret using Shamir's (t,n)-threshold scheme.
 *
 * Algorithm:
 *   1. Set a_0 = secret
 *   2. Choose a_1,...,a_{t-1} uniformly random from [0, p-1]
 *   3. For each party i = 1..n: share_i = f(i) mod p
 *      where f(x) = a_0 + a_1*x + ... + a_{t-1}*x^{t-1}
 *
 * Parameters:
 *   secret      — value in [0, p-1] to be shared
 *   n           — total number of parties
 *   t           — threshold (t ≤ n)
 *   prime       — modulus p (must be prime > n)
 *   shares_out  — output array of n shares (caller must free each and outer)
 *
 * Returns 0 on success, -1 on parameter error.
 *
 * Complexity: O(n * t) — evaluating degree t-1 polynomial at n points
 */
int sss_shamir_share(long long secret, int n, int t, long long prime,
                     SSS_Share **shares_out);

/*
 * Reconstruct a secret from at least t shares using Lagrange interpolation.
 *
 * Lagrange basis polynomial for point j:
 *   L_j(0) = Π_{k≠j} (0 - x_k) / (x_j - x_k) mod p
 *
 * The secret is:
 *   s = Σ_j y_j * L_j(0) mod p
 *
 * Parameters:
 *   shares      — array of at least t shares
 *   n_shares    — number of shares provided (must be ≥ t)
 *   prime       — modulus p
 *   secret_out  — output reconstructed secret
 *
 * Returns 0 on success, -1 on parameter error.
 *
 * Complexity: O(n_shares^2) or O(n_shares * t) with optimization
 */
int sss_shamir_reconstruct(const SSS_Share *shares, int n_shares, int t,
                           long long prime, long long *secret_out);

/*
 * Verify that a share batch is consistent (all shares lie on same
 * degree t-1 polynomial). Used in Verifiable Secret Sharing (VSS).
 *
 * For each pair of parties (i,j), check that the interpolated polynomial
 * from shares of these parties produces consistent values for all other
 * parties.
 *
 * Returns 1 if consistent, 0 if inconsistent (cheating detected).
 */
int sss_verify_consistency(const SSS_Share *shares, int n_shares, int t,
                           long long prime);

/* ── Additive Secret Sharing ─────────────────────────────────── */

/*
 * Create n additive shares of secret mod prime.
 * s = (s_1 + s_2 + ... + s_n) mod p
 *
 * First n-1 shares are random, last share = secret - Σ_{i=1}^{n-1} s_i mod p
 */
int sss_additive_share(long long secret, int n, long long prime,
                       long long *shares_out);

/*
 * Reconstruct from additive shares: s = Σ s_i mod p
 */
long long sss_additive_reconstruct(const long long *shares, int n,
                                   long long prime);

/* ── Homomorphic Operations on Shares ────────────────────────── */

/*
 * Add two shared values by adding shares locally (no communication).
 * Given shares of a and b, produce shares of (a+b) mod p.
 *
 * For Shamir: add corresponding shares: z_i = a_i + b_i mod p
 * Threshold preserved (degree is max of the two polynomials).
 */
int sss_homomorphic_add(const SSS_ShareBatch *a, const SSS_ShareBatch *b,
                        SSS_ShareBatch *result);

/*
 * Multiply a shared value by a public constant c.
 * Shares of c*a: each share multiplied by c mod p.
 */
int sss_homomorphic_scalar_mul(const SSS_ShareBatch *a, long long scalar,
                               SSS_ShareBatch *result);

/* ── Share Management ────────────────────────────────────────── */
SSS_ShareBatch* sss_batch_create(int n, long long prime);
void            sss_batch_free(SSS_ShareBatch *b);
SSS_ShareBatch* sss_batch_clone(const SSS_ShareBatch *b);
void            sss_print_shares(const SSS_Share *shares, int n, long long prime);

/* ── GF(p) Arithmetic Utilities ──────────────────────────────── */

/* Modular arithmetic with correct handling of negative numbers */
long long gf_add(long long a, long long b, long long p);
long long gf_sub(long long a, long long b, long long p);
long long gf_mul(long long a, long long b, long long p);
long long gf_neg(long long a, long long p);

/*
 * Modular multiplicative inverse: a^{-1} mod p using extended Euclidean.
 * Returns 0 if no inverse exists (a ≡ 0 mod p).
 *
 * Complexity: O(log p)
 */
long long gf_inv(long long a, long long p);

/*
 * Modular exponentiation: a^e mod p, by repeated squaring.
 * Complexity: O(log e)
 */
long long gf_pow(long long a, long long e, long long p);

/*
 * Test if n is prime using deterministic Miller-Rabin for n < 3,474,749,660,383.
 * Uses Miller-Rabin with bases {2, 3, 5, 7, 11, 13, 17}.
 *
 * Complexity: O(log^3 n)
 */
int gf_is_prime(long long n);

/*
 * Find smallest prime ≥ n. Used for choosing a suitable prime p.
 */
long long gf_next_prime(long long n);

/* Random number in [0, p-1] (uses rand(), suitable for demonstration) */
long long gf_random(long long p);

#endif /* SECRET_SHARING_H */
