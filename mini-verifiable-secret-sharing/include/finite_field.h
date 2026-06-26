/*
 * finite_field.h — Finite Field Arithmetic GF(p)
 *
 * Implements arithmetic in the prime field GF(p), including:
 * - Modular addition, subtraction, multiplication
 * - Modular inverse (Extended Euclidean Algorithm)
 * - Modular exponentiation (square-and-multiply)
 * - Legendre symbol and quadratic residue testing
 * - Primitive root finding
 *
 * Knowledge coverage:
 *   L1: Finite field GF(p), field axioms (associative, commutative, distributive)
 *   L2: Prime modulus, modular arithmetic, cyclic group
 *   L3: Extended Euclidean Algorithm, Fermat's Little Theorem
 *
 * Reference: Shoup §2, Menezes-Vanstone-Oorschot §2.4
 * Courses: MIT 6.875, Stanford CS255
 */

#ifndef FINITE_FIELD_H
#define FINITE_FIELD_H

#include <stdlib.h>
#include <stdint.h>
#include "vss_types.h"

/* ── Basic modular operations ──────────────────────────────── */
int     gf_init(GFElement* a, uint64_t value, uint64_t p);
uint64_t gf_mod(uint64_t a, uint64_t p);
uint64_t gf_add(uint64_t a, uint64_t b, uint64_t p);
uint64_t gf_sub(uint64_t a, uint64_t b, uint64_t p);
uint64_t gf_mul(uint64_t a, uint64_t b, uint64_t p);
uint64_t gf_neg(uint64_t a, uint64_t p);
int     gf_eq(uint64_t a, uint64_t b, uint64_t p);

/* ── Extended Euclidean Algorithm (GCD and inverse) ────────── */
uint64_t gf_gcd(uint64_t a, uint64_t b);
uint64_t gf_gcd_extended(uint64_t a, uint64_t b,
                         int64_t* x, int64_t* y);
uint64_t gf_inv(uint64_t a, uint64_t p);
int      gf_has_inv(uint64_t a, uint64_t p);

/* ── Modular exponentiation ────────────────────────────────── */
uint64_t gf_pow(uint64_t base, uint64_t exp, uint64_t p);
uint64_t gf_pow_safe(uint64_t base, uint64_t exp, uint64_t p);

/* ── Legendre symbol and quadratic residues ─────────────────── */
int      gf_legendre(uint64_t a, uint64_t p);
int      gf_is_quadratic_residue(uint64_t a, uint64_t p);
uint64_t gf_sqrt(uint64_t a, uint64_t p);

/* ── Primitive root / generator ────────────────────────────── */
uint64_t gf_primitive_root(uint64_t p);
int      gf_is_generator(uint64_t g, uint64_t p);
uint64_t gf_order(uint64_t g, uint64_t p);

/* ── Prime number utilities ────────────────────────────────── */
int      gf_is_prime_naive(uint64_t n);
int      gf_is_prime_miller_rabin(uint64_t n, int rounds);
int      gf_is_safe_prime(uint64_t p, uint64_t* q_out);
uint64_t gf_next_prime(uint64_t n);
uint64_t gf_random_prime(int bits);

/* ── Random number generation (mod p) ──────────────────────── */
uint64_t gf_random_mod(uint64_t p);
uint64_t gf_random_nonzero(uint64_t p);
void     gf_random_poly_coeffs(uint64_t* coeffs, int count,
                                uint64_t p);

/* ── Chinese Remainder Theorem ─────────────────────────────── */
uint64_t gf_crt(uint64_t a1, uint64_t m1,
                uint64_t a2, uint64_t m2);
uint64_t gf_crt_multi(const uint64_t* a, const uint64_t* m,
                       int count);

/* ── Batch modular operations ──────────────────────────────── */
void  gf_batch_add(uint64_t* out, const uint64_t* a,
                    const uint64_t* b, int count, uint64_t p);
void  gf_batch_mul(uint64_t* out, const uint64_t* a,
                    const uint64_t* b, int count, uint64_t p);
void  gf_batch_pow(uint64_t* out, const uint64_t* bases,
                    const uint64_t* exps, int count, uint64_t p);

/* ── String/hex conversion ─────────────────────────────────── */
void   gf_to_hex(uint64_t a, char* buf, int buflen);
int    gf_from_hex(const char* hex, uint64_t* out);

#endif /* FINITE_FIELD_H */
