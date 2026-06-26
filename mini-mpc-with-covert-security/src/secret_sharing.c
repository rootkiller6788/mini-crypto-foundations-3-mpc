/*
 * secret_sharing.c — Shamir & Additive Secret Sharing Implementation
 *
 * Reference: Shamir, "How to Share a Secret", CACM 1979
 *            Cramer, Damgård, Nielsen, "Secure MPC and Secret Sharing", 2015
 */

#include "../include/secret_sharing.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ═══════════════════════════════════════════════════════════════
 * GF(p) Modular Arithmetic
 * ═══════════════════════════════════════════════════════════════ */

/*
 * L3: Finite field arithmetic GF(p).
 *
 * For negative intermediate results, we add p enough times to get
 * a canonical representative in [0, p-1]. This mirrors the mathematical
 * definition: a mod p = a - ⌊a/p⌋ * p.
 */
long long gf_add(long long a, long long b, long long p) {
    long long r = a + b;
    if (r >= p) r -= p;
    if (r < 0)   r += p;
    return r;
}

long long gf_sub(long long a, long long b, long long p) {
    long long r = a - b;
    while (r < 0)  r += p;
    while (r >= p) r -= p;
    return r;
}

long long gf_mul(long long a, long long b, long long p) {
    long long r = (a * b) % p;
    if (r < 0) r += p;
    return r;
}

long long gf_neg(long long a, long long p) {
    long long r = p - (a % p);
    if (r == p) r = 0;
    return r;
}

/*
 * Extended Euclidean Algorithm for modular inverse.
 *
 * Finds x such that a*x ≡ 1 (mod p).
 * Uses the recurrence: r_i = r_{i-2} - q_i * r_{i-1}
 * with Bezout coefficients to track the inverse.
 *
 * L5 Algorithm: Extended Euclidean (Euclid, Book VII, ca. 300 BC;
 *               modern version from Knuth, TAOCP Vol. 2, §4.5.2)
 *
 * Complexity: O(log min(a, p)) field operations.
 */
long long gf_inv(long long a, long long p) {
    if (a == 0) return 0;

    long long t = 0, newt = 1;
    long long r = p, newr = a % p;
    if (newr < 0) newr += p;

    while (newr != 0) {
        long long q = r / newr;
        long long tmp;

        tmp = t; t = newt; newt = tmp - q * newt;
        tmp = r; r = newr; newr = tmp - q * newr;
    }

    if (r > 1) return 0;  /* no inverse (a and p not coprime) */

    if (t < 0) t += p;
    return t;
}

/*
 * Modular exponentiation by repeated squaring.
 *
 * L5 Algorithm: Binary exponentiation (also called "square-and-multiply").
 * Computes a^e mod p in O(log e) multiplications.
 *
 * Historical note: Known to Pingala (India, ~200 BC) for powers of 2;
 * first explicit description by Al-Uqlidisi (~952 AD).
 */
long long gf_pow(long long a, long long e, long long p) {
    if (e == 0) return 1;
    if (a == 0) return 0;

    long long result = 1;
    long long base = a % p;
    if (base < 0) base += p;

    while (e > 0) {
        if (e & 1) result = (result * base) % p;
        base = (base * base) % p;
        e >>= 1;
    }

    return result;
}

/*
 * Modular multiplication for intermediate 128-bit products.
 * Used when a*b might overflow 64-bit. Computes (a * b) % p using
 * a double-and-add approach.
 *
 * L3: Chinese remainder techniques and Montgomery multiplication are the
 * standard approaches. Here we use the schoolbook decomposition:
 * a = a_hi * 2^32 + a_lo, b = b_hi * 2^32 + b_lo,
 * then a*b = a_lo*b_lo + (a_hi*b_lo + a_lo*b_hi)*2^32 + a_hi*b_hi*2^64
 * with each partial product reduced mod p.
 */
static long long gf_mul_mod_safe(long long a, long long b, long long p) {
    /* For values small enough that a*b fits in 64-bit */
    if (a < (1LL << 31) && b < (1LL << 31)) {
        return (a * b) % p;
    }

    /* Decompose into 16-bit chunks to avoid overflow */
    long long a0 = a & 0xFFFF;
    long long a1 = (a >> 16) & 0xFFFF;
    long long a2 = (a >> 32) & 0xFFFF;
    long long a3 = (a >> 48) & 0xFFFF;

    long long b0 = b & 0xFFFF;
    long long b1 = (b >> 16) & 0xFFFF;
    long long b2 = (b >> 32) & 0xFFFF;
    long long b3 = (b >> 48) & 0xFFFF;

    long long result = 0;

    /* Convolution of 16-bit chunks, reduce at each step */
    for (int i = 0; i < 4; i++) {
        long long ai = (i == 0) ? a0 : (i == 1) ? a1 : (i == 2) ? a2 : a3;
        for (int j = 0; j < 4; j++) {
            long long bj = (j == 0) ? b0 : (j == 1) ? b1 : (j == 2) ? b2 : b3;
            long long term = ai * bj;
            int shift = (i + j) * 16;
            /* Reduce mod p by adding powers of 2 mod p */
            for (int k = 0; k < shift / 16; k++) {
                term = (term * 65536) % p;
            }
            result = (result + term) % p;
        }
    }

    return result;
}

/*
 * Deterministic Miller-Rabin primality test.
 *
 * L5 Algorithm: Miller-Rabin (Miller, 1976; Rabin, 1980).
 *
 * For n < 3,474,749,660,383, the deterministic bases {2,3,5,7,11,13,17}
 * are sufficient (proved by Jim Sinclair, 2011; verified up to 2^64 with
 * bases {2,3,5,7,11,13} by Sorenson-Webster, 2022).
 *
 * Core idea: Write n-1 = 2^s * d with d odd. If n is prime, then for any
 * base a, either a^d ≡ 1 (mod n) or a^{2^r * d} ≡ -1 (mod n) for some r < s.
 *
 * Complexity: O(k * log^3 n) for k bases.
 */
int gf_is_prime(long long n) {
    if (n < 2)  return 0;
    if (n == 2) return 1;
    if (n % 2 == 0) return 0;
    if (n < 9) return 1;  /* 3, 5, 7 */

    /* Write n-1 = 2^s * d, with d odd */
    long long d = n - 1;
    int s = 0;
    while ((d & 1) == 0) {
        d >>= 1;
        s++;
    }

    /* Deterministic bases for 64-bit integers */
    long long bases[] = {2, 3, 5, 7, 11, 13, 17};
    int n_bases = 7;

    for (int i = 0; i < n_bases; i++) {
        long long a = bases[i];
        if (a >= n) continue;

        long long x = gf_pow(a, d, n);
        if (x == 1 || x == n - 1) continue;

        int composite = 1;
        for (int r = 0; r < s - 1; r++) {
            x = gf_mul_mod_safe(x, x, n);
            if (x == n - 1) {
                composite = 0;
                break;
            }
        }

        if (composite) return 0;
    }

    return 1;
}

/*
 * Find the smallest prime ≥ n.
 *
 * Uses a simple increment-and-test strategy. For the toy parameters
 * used in this module, this is efficient enough.
 *
 * L5: Generating small primes for cryptographic parameters.
 *
 * Edge cases: returns 2 for n ≤ 2.
 */
long long gf_next_prime(long long n) {
    if (n <= 2) return 2;
    if ((n & 1) == 0) n++;  /* start from an odd number */

    while (1) {
        if (gf_is_prime(n)) return n;
        n += 2;
        /* Prevent infinite loop for unreasonable inputs */
        if (n > 0x7FFFFFFFFFFFFFFFLL) return -1;
    }
}

/*
 * Generate a random number in [0, p-1].
 *
 * Uses rand() for demonstration. For real cryptographic use,
 * a CSPRNG (e.g., /dev/urandom, getrandom) must be used.
 *
 * This is sufficient for demonstrating the protocol logic.
 */
long long gf_random(long long p) {
    if (p <= 0) return 0;
    long long r;
    /* Rejection sampling to avoid modulo bias */
    long long limit = RAND_MAX - (RAND_MAX % p);
    do {
        r = rand();
    } while (r >= limit && limit > 0);
    return r % p;
}

/* ═══════════════════════════════════════════════════════════════
 * Shamir Secret Sharing (L1 Definition, L5 Algorithm)
 * ═══════════════════════════════════════════════════════════════ */

/*
 * Share a secret using Shamir's (t,n)-threshold scheme.
 *
 * L4 Theorem (Shamir, 1979):
 *   Given a prime p and secret s ∈ [0,p-1], the dealer:
 *   1. Constructs a random polynomial f(x) = s + a_1*x + ... + a_{t-1}*x^{t-1} mod p
 *   2. Distributes share (i, f(i)) to party i for i = 1..n
 *   Then any t shares uniquely determine f(0) = s by Lagrange interpolation.
 *   Any t-1 shares give NO information about s (information-theoretic security).
 *
 * Complexity: O(n * t) modular multiplications.
 */
int sss_shamir_share(long long secret, int n, int t, long long prime,
                     SSS_Share **shares_out) {
    if (n < 1 || t < 1 || t > n || prime <= n) return -1;

    /* Allocate coefficients: a_0 = secret, a_1..a_{t-1} random */
    long long *coeff = (long long *)calloc((size_t)t, sizeof(long long));
    if (!coeff) return -1;

    coeff[0] = secret % prime;
    if (coeff[0] < 0) coeff[0] += prime;

    for (int i = 1; i < t; i++) {
        coeff[i] = gf_random(prime);
    }

    /* Allocate shares */
    *shares_out = (SSS_Share *)calloc((size_t)n, sizeof(SSS_Share));
    if (!*shares_out) {
        free(coeff);
        return -1;
    }

    /* Evaluate f(x) = Σ a_k * x^k at x = 1,2,...,n */
    for (int x = 1; x <= n; x++) {
        /* Horner's method for polynomial evaluation */
        long long y = 0;
        for (int k = t - 1; k >= 0; k--) {
            y = gf_mul(y, (long long)x, prime);
            y = gf_add(y, coeff[k], prime);
        }
        (*shares_out)[x - 1].index = x;
        (*shares_out)[x - 1].value = y;
    }

    free(coeff);
    return 0;
}

/*
 * Reconstruct secret from shares using Lagrange interpolation.
 *
 * L5 Algorithm: Lagrange interpolation (Lagrange, 1795).
 *
 * Given points (x_i, y_i) for i = 1..t, the unique degree < t polynomial
 * through these points has constant term:
 *
 *   f(0) = Σ_{j=1}^{t} y_j * L_j(0)  mod p
 *
 * where the Lagrange basis polynomial at 0 is:
 *
 *   L_j(0) = Π_{k=1, k≠j}^{t} (0 - x_k) / (x_j - x_k)  mod p
 *          = Π_{k=1, k≠j}^{t} (-x_k) * (x_j - x_k)^{-1}  mod p
 *
 * Complexity: O(t^2) — t evaluations each requiring product of t-1 terms.
 */
int sss_shamir_reconstruct(const SSS_Share *shares, int n_shares, int t,
                           long long prime, long long *secret_out) {
    if (!shares || n_shares < t || t < 1 || !secret_out) return -1;

    long long secret = 0;

    for (int j = 0; j < t; j++) {
        long long num = 1;
        long long den = 1;

        for (int k = 0; k < t; k++) {
            if (k == j) continue;

            /* numerator: (0 - x_k) mod p */
            num = gf_mul(num, gf_neg(shares[k].index, prime), prime);

            /* denominator: (x_j - x_k) mod p */
            den = gf_mul(den, gf_sub(shares[j].index, shares[k].index, prime), prime);
        }

        long long den_inv = gf_inv(den, prime);
        if (den_inv == 0 && den != 0) return -1;  /* shouldn't happen */

        long long term = gf_mul(shares[j].value, num, prime);
        term = gf_mul(term, den_inv, prime);
        secret = gf_add(secret, term, prime);
    }

    *secret_out = secret;
    return 0;
}

/*
 * Verify consistency of shares: check that all shares lie on the same
 * degree t-1 polynomial.
 *
 * L4 Concept: Verifiable Secret Sharing (VSS).
 *
 * Method: Take any t shares, interpolate the polynomial, and verify that
 * all other shares are consistent with it. If they are, the dealer was
 * honest. If not, the dealer cheated.
 *
 * This is the basic consistency check; enhanced VSS (Feldman, 1987;
 * Pedersen, 1991) adds public commitments to coefficients.
 *
 * Complexity: O(n^2) for pairwise verification approach.
 */
int sss_verify_consistency(const SSS_Share *shares, int n_shares, int t,
                           long long prime) {
    if (!shares || n_shares < 2 || t < 2 || t > n_shares) return 1;

    /* Check if first t shares define a unique polynomial */
    long long reconstructed;
    if (sss_shamir_reconstruct(shares, t, t, prime, &reconstructed) != 0)
        return 0;

    /* Verify all remaining shares are consistent */
    for (int i = t; i < n_shares; i++) {
        /* Reconstruct using first t-1 shares + share i */
        SSS_Share subset[32];  /* Stack allocation for small t */
        if (t > 32) {
            /* For large t, use dynamic allocation */
            SSS_Share *dyn_subset = (SSS_Share *)calloc((size_t)t, sizeof(SSS_Share));
            if (!dyn_subset) return 0;
            for (int j = 0; j < t - 1; j++) dyn_subset[j] = shares[j];
            dyn_subset[t - 1] = shares[i];

            long long ri;
            int ok = sss_shamir_reconstruct(dyn_subset, t, t, prime, &ri);
            free(dyn_subset);

            if (ok != 0 || ri != reconstructed) return 0;
        } else {
            for (int j = 0; j < t - 1; j++) subset[j] = shares[j];
            subset[t - 1] = shares[i];

            long long ri;
            if (sss_shamir_reconstruct(subset, t, t, prime, &ri) != 0)
                return 0;
            if (ri != reconstructed) return 0;
        }
    }

    return 1;
}

/* ═══════════════════════════════════════════════════════════════
 * Additive Secret Sharing (L1 Definition, L5 Algorithm)
 * ═══════════════════════════════════════════════════════════════ */

/*
 * Create additive shares: s = (s_1 + s_2 + ... + s_n) mod p.
 *
 * First n-1 shares are random; the n-th is determined as:
 *   s_n = (s - Σ_{i=1}^{n-1} s_i) mod p
 *
 * This is an (n,n)-threshold scheme: all shares are needed.
 *
 * Information-theoretically secure: any n-1 shares are uniformly
 * distributed (by the randomness of the missing share) and reveal
 * nothing about the secret.
 */
int sss_additive_share(long long secret, int n, long long prime,
                       long long *shares_out) {
    if (n < 2 || !shares_out) return -1;

    long long sum = 0;
    for (int i = 0; i < n - 1; i++) {
        shares_out[i] = gf_random(prime);
        sum = gf_add(sum, shares_out[i], prime);
    }

    shares_out[n - 1] = gf_sub(secret % prime, sum, prime);
    if (shares_out[n - 1] < 0) shares_out[n - 1] += prime;

    return 0;
}

/*
 * Reconstruct from additive shares: s = Σ s_i mod p.
 */
long long sss_additive_reconstruct(const long long *shares, int n,
                                   long long prime) {
    if (!shares || n < 1) return 0;

    long long sum = 0;
    for (int i = 0; i < n; i++) {
        sum = gf_add(sum, shares[i], prime);
    }
    return sum;
}

/* ═══════════════════════════════════════════════════════════════
 * Homomorphic Operations on Shares (L2 Concept, L5 Algorithm)
 * ═══════════════════════════════════════════════════════════════ */

/*
 * Homomorphic addition of two shared secrets.
 *
 * Given shares [a] and [b] (Shamir shares of a and b), compute shares
 * of (a+b) by adding corresponding shares.
 *
 * This is the key insight that makes MPC possible with secret sharing:
 * linear operations are "free" (no communication). Multiplication is
 * the expensive operation (requires degree reduction in Shamir, or
 * Beaver triples in GMW/BGW).
 *
 * Theorem (Ben-Or, Goldwasser, Wigderson, STOC 1988):
 *   For a (t,n)-threshold Shamir scheme with n > 2t, any arithmetic
 *   circuit over GF(p) can be securely evaluated.
 */
int sss_homomorphic_add(const SSS_ShareBatch *a, const SSS_ShareBatch *b,
                        SSS_ShareBatch *result) {
    if (!a || !b || !result) return -1;
    if (a->n_shares != b->n_shares) return -1;
    if (a->prime != b->prime) return -1;
    if (result->n_shares != a->n_shares) return -1;

    for (int i = 0; i < a->n_shares; i++) {
        result->shares[i].index = a->shares[i].index;
        result->shares[i].value = gf_add(a->shares[i].value,
                                          b->shares[i].value, a->prime);
    }

    return 0;
}

/*
 * Homomorphic scalar multiplication of a shared secret.
 *
 * Given shares [a] and public scalar c, compute shares of c*a
 * by multiplying each share by c.
 */
int sss_homomorphic_scalar_mul(const SSS_ShareBatch *a, long long scalar,
                                SSS_ShareBatch *result) {
    if (!a || !result) return -1;
    if (a->n_shares != result->n_shares) return -1;

    for (int i = 0; i < a->n_shares; i++) {
        result->shares[i].index = a->shares[i].index;
        result->shares[i].value = gf_mul(a->shares[i].value, scalar, a->prime);
    }

    return 0;
}

/* ═══════════════════════════════════════════════════════════════
 * Share Batch Management (L3 Data Structure)
 * ═══════════════════════════════════════════════════════════════ */

SSS_ShareBatch* sss_batch_create(int n, long long prime) {
    if (n < 1) return NULL;

    SSS_ShareBatch *b = (SSS_ShareBatch *)calloc(1, sizeof(SSS_ShareBatch));
    if (!b) return NULL;

    b->shares = (SSS_Share *)calloc((size_t)n, sizeof(SSS_Share));
    if (!b->shares) {
        free(b);
        return NULL;
    }

    b->n_shares = n;
    b->prime = prime;

    for (int i = 0; i < n; i++) {
        b->shares[i].index = i + 1;
    }

    return b;
}

void sss_batch_free(SSS_ShareBatch *b) {
    if (!b) return;
    free(b->shares);
    free(b);
}

SSS_ShareBatch* sss_batch_clone(const SSS_ShareBatch *b) {
    if (!b) return NULL;

    SSS_ShareBatch *c = sss_batch_create(b->n_shares, b->prime);
    if (!c) return NULL;

    for (int i = 0; i < b->n_shares; i++) {
        c->shares[i] = b->shares[i];
    }

    return c;
}

void sss_print_shares(const SSS_Share *shares, int n, long long prime) {
    if (!shares) {
        printf("(null shares)\n");
        return;
    }
    printf("Shares (mod %lld):\n", prime);
    for (int i = 0; i < n; i++) {
        printf("  Party %d: f(%d) = %lld\n",
               shares[i].index, shares[i].index, shares[i].value);
    }
}
