/*
 * polynomial.h — Polynomial Operations over GF(p)
 *
 * Implements polynomial arithmetic over finite fields, used as the
 * mathematical foundation for all secret sharing schemes.
 *
 * Operations include:
 * - Evaluation (Horner's method)
 * - Lagrange interpolation
 * - Addition, subtraction, multiplication
 * - Scalar multiplication
 * - Polynomial division (for degree reduction)
 *
 * Knowledge coverage:
 *   L1: Polynomial ring GF(p)[x], degree, coefficient
 *   L2: Polynomial interpolation, evaluation
 *   L3: Lagrange basis polynomials, Horner's method
 *   L4: Lagrange interpolation theorem (unique degree < k polynomial
 *       through k distinct points)
 *   L5: Horner evaluation O(n), Lagrange interpolation O(n²)
 *
 * Reference: Shamir (1979), Berlekamp §2, Knuth §4.6
 * Courses: MIT 6.875, Stanford CS355, CMU 15-751
 */

#ifndef POLYNOMIAL_H
#define POLYNOMIAL_H

#include <stdlib.h>
#include <stdint.h>
#include "vss_types.h"
#include "finite_field.h"

/* ── Construction / Destruction ────────────────────────────── */
GFPolynomial* poly_create(int degree, uint64_t p);
GFPolynomial* poly_create_from_coeffs(const uint64_t* coeffs,
                                       int degree, uint64_t p);
void          poly_free(GFPolynomial* poly);
GFPolynomial* poly_clone(const GFPolynomial* poly);
GFPolynomial* poly_random(int degree, uint64_t p);
GFPolynomial* poly_random_with_secret(uint64_t secret, int degree,
                                       uint64_t p);

/* ── Coefficient access ────────────────────────────────────── */
int      poly_set_coeff(GFPolynomial* poly, int index, uint64_t val);
uint64_t poly_get_coeff(const GFPolynomial* poly, int index);
uint64_t poly_constant_term(const GFPolynomial* poly);
int      poly_trim(GFPolynomial* poly);  /* remove trailing zeros */
int      poly_is_zero(const GFPolynomial* poly);

/* ── Evaluation ────────────────────────────────────────────── */
uint64_t poly_eval(const GFPolynomial* poly, uint64_t x);
uint64_t poly_eval_horner(const GFPolynomial* poly, uint64_t x);
void     poly_eval_batch(const GFPolynomial* poly,
                          const uint64_t* xs, uint64_t* ys,
                          int count);

/* ── Lagrange Interpolation ────────────────────────────────── */
uint64_t poly_lagrange_interpolate(const uint64_t* xs,
                                    const uint64_t* ys,
                                    int k, uint64_t x_target,
                                    uint64_t p);
uint64_t poly_lagrange_interpolate_at_zero(const uint64_t* xs,
                                             const uint64_t* ys,
                                             int k, uint64_t p);
uint64_t poly_lagrange_basis(int j, const uint64_t* xs,
                              int k, uint64_t x, uint64_t p);

/* ── Arithmetic ────────────────────────────────────────────── */
GFPolynomial* poly_add(const GFPolynomial* a, const GFPolynomial* b);
GFPolynomial* poly_sub(const GFPolynomial* a, const GFPolynomial* b);
GFPolynomial* poly_mul(const GFPolynomial* a, const GFPolynomial* b);
GFPolynomial* poly_scalar_mul(const GFPolynomial* a, uint64_t scalar);
GFPolynomial* poly_div_quotient(const GFPolynomial* a,
                                 const GFPolynomial* b);
GFPolynomial* poly_derivative(const GFPolynomial* poly);

/* ── Utility ────────────────────────────────────────────────── */
void   poly_print(const GFPolynomial* poly);
void   poly_print_short(const GFPolynomial* poly);
int    poly_compare(const GFPolynomial* a, const GFPolynomial* b);
int    poly_degree_after_trim(const GFPolynomial* poly);

#endif /* POLYNOMIAL_H */
