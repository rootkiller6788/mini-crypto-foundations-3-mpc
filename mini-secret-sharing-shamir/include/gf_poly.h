/*
 * gf_poly.h — Finite Field Arithmetic & Polynomials over GF(p)
 *
 * L3 Mathematical Structure:
 *   GF(p) = {0, 1, ..., p-1} with arithmetic mod p, where p is prime.
 *   Polynomial ring GF(p)[x] = polynomials with coefficients in GF(p).
 *
 * The security of Shamir's Secret Sharing relies on the fact that a polynomial
 * of degree ≤ t-1 over GF(p) is uniquely determined by t points, but any t-1
 * points give no information about the constant term (the secret).
 *
 * Key Concepts (L2):
 *   - Modular arithmetic: addition, subtraction, multiplication, inversion
 *   - Extended Euclidean algorithm for modular inverse
 *   - Polynomial evaluation (Horner's method)
 *   - Polynomial arithmetic: add, subtract, multiply, divide with remainder
 *   - Barrett reduction for efficient modular multiplication
 *   - Primitive root detection
 *
 * Reference:
 *   Shamir, A. "How to Share a Secret" (CACM 1979)
 *   Shoup, V. "A Computational Introduction to Number Theory and Algebra" (2008)
 *   Knuth, D.E. "The Art of Computer Programming" Vol 2, §4.6.1
 *
 * Courses: MIT 6.875, Stanford CS355, ETH 263-4650, Princeton COS 551
 */

#ifndef GF_POLY_H
#define GF_POLY_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* ================================================================
 * GF(p) — Prime Field Elements
 *
 * We use uint64_t to store field elements. The prime p must satisfy:
 *   p^2 < 2^64, i.e., p < 2^32
 * This ensures multiplication (a*b mod p) fits in 64 bits before reduction.
 *
 * For larger primes, use GMP or a big-integer library.
 * ================================================================ */

typedef uint64_t GFElem;          /* A field element mod p */
typedef uint64_t GFPrime;         /* The prime modulus */

/* Error codes for GF operations */
typedef enum {
    GF_OK = 0,
    GF_ERR_PRIME_TOO_LARGE,       /* p^2 >= 2^64, overflow risk */
    GF_ERR_NOT_PRIME,              /* p is not prime */
    GF_ERR_DIVISION_BY_ZERO,       /* attempt to divide by 0 */
    GF_ERR_NO_INVERSE,             /* element not invertible (0) */
    GF_ERR_ELEMENT_OUT_OF_RANGE,   /* element >= p */
    GF_ERR_DEGREE_MISMATCH         /* polynomial degree mismatch */
} GFError;

/* ================================================================
 * GF(p) Core Arithmetic
 * ================================================================ */

/* Miller-Rabin primality test for 64-bit integers.
 * Uses deterministic bases for n < 2^64:
 *   {2, 325, 9375, 28178, 450775, 9780504, 1795265022}
 * (Jaeschke 1993, verified by Jiang & Deng 2014).
 * Complexity: O(log³ n) per test.
 */
bool gf_is_prime(GFPrime n);

/* Find smallest prime >= min_val and < 2^32. */
GFPrime gf_find_next_prime(GFPrime min_val);

/* Modular addition: (a + b) mod p.
 * Uses subtraction to avoid overflow: if a >= p-b then a-(p-b) else a+b.
 */
GFElem gf_add(GFElem a, GFElem b, GFPrime p);

/* Modular subtraction: (a - b + p) % p, handling wraparound correctly. */
GFElem gf_sub(GFElem a, GFElem b, GFPrime p);

/* Modular negation: (-a) mod p = p - a (or 0 if a=0) */
GFElem gf_neg(GFElem a, GFPrime p);

/* Modular multiplication: (a * b) mod p.
 * Uses 128-bit intermediate (__int128) to avoid overflow.
 */
GFElem gf_mul(GFElem a, GFElem b, GFPrime p);

/* Modular inverse: a^{-1} mod p, using Extended Euclidean Algorithm.
 * Guaranteed to exist for all a != 0 since p is prime.
 * Complexity: O(log p).
 */
GFElem gf_inv(GFElem a, GFPrime p);

/* Modular division: a / b mod p = a * b^{-1} mod p */
GFElem gf_div(GFElem a, GFElem b, GFPrime p);

/* Modular exponentiation: a^e mod p, binary exponentiation.
 * Complexity: O(log e) multiplications.
 */
GFElem gf_pow(GFElem a, GFElem e, GFPrime p);

/* Legendre symbol (a|p): 0 if a≡0; 1 if a is quadratic residue; -1 otherwise.
 * Computed via Euler's criterion: a^{(p-1)/2} mod p.
 */
int gf_legendre(GFElem a, GFPrime p);

/* Modular square root (Tonelli-Shanks algorithm).
 * Returns r such that r^2 ≡ a (mod p), or error if none exists.
 * Complexity: O(log² p).
 */
GFElem gf_sqrt(GFElem a, GFPrime p);

/* Barrett reduction precomputation.
 * Precomputes mu = floor(2^(2k) / p) where k = ceil(log_2 p).
 */
typedef struct {
    GFPrime p;
    int     k;
    uint64_t mu;
} BarrettContext;

BarrettContext barrett_init(GFPrime p);
GFElem barrett_reduce(BarrettContext* ctx, uint64_t x_hi, uint64_t x_lo);

/* Montgomery multiplication context.
 * Montgomery form of a: aR mod p where R = 2^64. Requires p odd.
 */
typedef struct {
    GFPrime p;
    uint64_t r_inv;
    uint64_t p_inv;
    uint64_t r_sq;
} MontgomeryContext;

MontgomeryContext montgomery_init(GFPrime p);
GFElem montgomery_to(GFElem a, MontgomeryContext* ctx);
GFElem montgomery_from(GFElem x, MontgomeryContext* ctx);
GFElem montgomery_mul(GFElem aR, GFElem bR, MontgomeryContext* ctx);

/* ================================================================
 * Polynomial over GF(p)
 * ================================================================ */

typedef struct {
    GFElem* coeffs;
    int     degree;
    GFPrime p;
} GFPoly;

/* Create polynomial from coefficient array. Trims trailing zeros. */
GFPoly* gf_poly_create(const GFElem* coeffs, int len, GFPrime p);

/* Create random polynomial of given degree with specified constant term.
 * Core operation of Shamir's deal phase:
 * f(x) = secret + a_1*x + ... + a_{t-1}*x^{t-1}
 */
GFPoly* gf_poly_random(int degree, GFElem secret, GFPrime p);

/* Deep copy */
GFPoly* gf_poly_copy(const GFPoly* poly);

/* Free memory */
void gf_poly_free(GFPoly* poly);

/* Evaluate at x using Horner's method. Complexity: O(deg). */
GFElem gf_poly_eval(const GFPoly* poly, GFElem x);

/* Batch evaluation at n points */
void gf_poly_multi_eval(const GFPoly* poly, const GFElem* xs, GFElem* ys, int n);

/* Check if zero polynomial */
bool gf_poly_is_zero(const GFPoly* poly);

/* Polynomial addition: h = f + g */
GFPoly* gf_poly_add(const GFPoly* f, const GFPoly* g);

/* Subtraction: h = f - g */
GFPoly* gf_poly_sub(const GFPoly* f, const GFPoly* g);

/* Multiplication: h = f * g (naive O(n^2) convolution) */
GFPoly* gf_poly_mul(const GFPoly* f, const GFPoly* g);

/* Scalar multiplication: h = c * f */
GFPoly* gf_poly_scale(const GFPoly* f, GFElem c);

/* Division with remainder: f = q * g + r, deg(r) < deg(g) */
GFPoly* gf_poly_div_rem(const GFPoly* f, const GFPoly* g, GFPoly** remainder);

/* Polynomial GCD (Euclidean algorithm). Returns monic. */
GFPoly* gf_poly_gcd(const GFPoly* f, const GFPoly* g);

/* Extended Euclidean: s*f + t*g = gcd(f,g) */
GFPoly* gf_poly_xgcd(const GFPoly* f, const GFPoly* g, GFPoly** s, GFPoly** t);

/* Formal derivative: f'(x) */
GFPoly* gf_poly_derivative(const GFPoly* poly);

/* Composition: f(g(x)) */
GFPoly* gf_poly_compose(const GFPoly* f, const GFPoly* g);

/* Find all roots by exhaustive search (small fields only) */
GFElem* gf_poly_find_roots(const GFPoly* poly, int* n_roots);

/* Shift: f(x + c) */
GFPoly* gf_poly_shift(const GFPoly* poly, GFElem c);

/* Print polynomial */
void gf_poly_print(const char* varname, const GFPoly* poly);

/* ================================================================
 * Utility
 * ================================================================ */

/* Random element of GF(p) */
GFElem gf_random_elem(GFPrime p);

/* n random distinct non-zero elements (for share indices) */
void gf_random_distinct_nonzero(GFElem* out, int n, GFPrime p);

/* Primitive root (generator) of GF(p)* */
GFElem gf_primitive_root(GFPrime p);

/* CRT for polynomials: f such that f ≡ r_i mod m_i */
GFPoly* gf_poly_crt(const GFPoly** remainders, const GFPoly** moduli, int k);

#endif /* GF_POLY_H */
