/*
 * polynomial.c ? Polynomial Operations over GF(p)
 *
 * Full implementation of polynomial arithmetic over finite fields.
 * This is the mathematical foundation of Shamir's secret sharing
 * and all VSS schemes built upon it.
 *
 * Key functions:
 *   - Horner's method for O(n) evaluation
 *   - Lagrange interpolation for secret reconstruction
 *   - Polynomial arithmetic (add, sub, mul, div)
 *
 * Knowledge coverage:
 *   L1: Polynomial ring GF(p)[x], degree, monomial basis
 *   L2: Polynomial interpolation, evaluation homomorphism
 *   L3: Lagrange basis polynomials ?_j(x) = ?_{m?j} (x-x_m)/(x_j-x_m)
 *   L4: Lagrange interpolation theorem ? unique degree < k poly
 *       through k distinct points over a field
 *   L5: Horner evaluation O(n), Lagrange interpolation O(n?),
 *       polynomial multiplication O(n?), division O(n?)
 *
 * Reference: Shamir (1979), Berlekamp ?2, Knuth ?4.6
 * Courses: MIT 6.875, Stanford CS355, CMU 15-751
 */

#include "polynomial.h"
#include <stdio.h>
#include <string.h>

GFPolynomial* poly_create(int degree, uint64_t p)
{
    if (degree < 0 || p < 2) return NULL;
    GFPolynomial* poly = (GFPolynomial*)calloc(1, sizeof(GFPolynomial));
    if (!poly) return NULL;
    poly->degree = degree;
    poly->capacity = degree + 1;
    poly->p = p;
    poly->coeffs = (uint64_t*)calloc((size_t)(degree + 1), sizeof(uint64_t));
    if (!poly->coeffs) { free(poly); return NULL; }
    return poly;
}

GFPolynomial* poly_create_from_coeffs(const uint64_t* coeffs,
                                       int degree, uint64_t p)
{
    if (!coeffs || degree < 0) return NULL;
    GFPolynomial* poly = poly_create(degree, p);
    if (!poly) return NULL;
    for (int i = 0; i <= degree; i++)
        poly->coeffs[i] = coeffs[i] % p;
    poly_trim(poly);
    return poly;
}

void poly_free(GFPolynomial* poly)
{
    if (!poly) return;
    free(poly->coeffs);
    free(poly);
}

GFPolynomial* poly_clone(const GFPolynomial* poly)
{
    if (!poly) return NULL;
    GFPolynomial* clone = poly_create(poly->degree, poly->p);
    if (!clone) return NULL;
    for (int i = 0; i <= poly->degree; i++)
        clone->coeffs[i] = poly->coeffs[i];
    clone->degree = poly->degree;
    return clone;
}

GFPolynomial* poly_random(int degree, uint64_t p)
{
    GFPolynomial* poly = poly_create(degree, p);
    if (!poly) return NULL;
    gf_random_poly_coeffs(poly->coeffs, degree + 1, p);
    /* Ensure leading coefficient is non-zero for exact degree */
    if (degree > 0 && poly->coeffs[degree] == 0)
        poly->coeffs[degree] = gf_random_nonzero(p);
    return poly;
}

GFPolynomial* poly_random_with_secret(uint64_t secret, int degree, uint64_t p)
{
    /* Creates a random polynomial f(x) with f(0) = secret.
     * This is the core operation in Shamir's secret sharing.
     * f(x) = secret + a_1*x + ... + a_t*x^t (mod p) */
    GFPolynomial* poly = poly_create(degree, p);
    if (!poly) return NULL;
    poly->coeffs[0] = secret % p;
    for (int i = 1; i <= degree; i++)
        poly->coeffs[i] = gf_random_mod(p);
    /* Ensure leading coefficient non-zero */
    if (degree > 0 && poly->coeffs[degree] == 0)
        poly->coeffs[degree] = gf_random_nonzero(p);
    return poly;
}

int poly_set_coeff(GFPolynomial* poly, int index, uint64_t val)
{
    if (!poly || index < 0) return VSS_ERR_NULL_POINTER;
    if (index >= poly->capacity) {
        /* Reallocate to accommodate new coefficient */
        int new_cap = index + 1;
        uint64_t* new_c = (uint64_t*)realloc(poly->coeffs,
                               (size_t)new_cap * sizeof(uint64_t));
        if (!new_c) return VSS_ERR_ALLOC_FAILED;
        /* Zero new entries */
        for (int i = poly->capacity; i < new_cap; i++) new_c[i] = 0;
        poly->coeffs = new_c;
        poly->capacity = new_cap;
    }
    poly->coeffs[index] = val % poly->p;
    if (index > poly->degree) poly->degree = index;
    return VSS_OK;
}

uint64_t poly_get_coeff(const GFPolynomial* poly, int index)
{
    if (!poly || index < 0 || index > poly->degree) return 0;
    return poly->coeffs[index];
}

uint64_t poly_constant_term(const GFPolynomial* poly)
{
    if (!poly) return 0;
    return poly->coeffs[0];
}

int poly_trim(GFPolynomial* poly)
{
    /* Remove trailing zero coefficients to normalize degree */
    if (!poly) return -1;
    while (poly->degree > 0 && poly->coeffs[poly->degree] == 0)
        poly->degree--;
    return poly->degree;
}

int poly_is_zero(const GFPolynomial* poly)
{
    if (!poly) return 1;
    for (int i = 0; i <= poly->degree; i++)
        if (poly->coeffs[i] != 0) return 0;
    return 1;
}

/* ?? Horner's Method ????????????????????????????????????????????
 * Evaluate polynomial at point x using Horner's scheme:
 *   f(x) = a_0 + x*(a_1 + x*(a_2 + ... + x*a_n)...)
 * Complexity: O(degree) multiplications.
 * L5: Horner's method ? optimal for single-point evaluation. */

uint64_t poly_eval(const GFPolynomial* poly, uint64_t x)
{
    return poly_eval_horner(poly, x);
}

uint64_t poly_eval_horner(const GFPolynomial* poly, uint64_t x)
{
    if (!poly) return 0;
    uint64_t p = poly->p;
    uint64_t result = 0;
    x = x % p;
    for (int i = poly->degree; i >= 0; i--) {
        result = gf_mul(result, x, p);
        result = gf_add(result, poly->coeffs[i], p);
    }
    return result;
}

void poly_eval_batch(const GFPolynomial* poly,
                      const uint64_t* xs, uint64_t* ys, int count)
{
    if (!poly || !xs || !ys) return;
    for (int i = 0; i < count; i++)
        ys[i] = poly_eval_horner(poly, xs[i]);
}

/* ?? Lagrange Interpolation ?????????????????????????????????????
 * Given k points (x_i, y_i), find the unique polynomial f of
 * degree < k such that f(x_i) = y_i for all i.
 *
 * Lagrange basis: ?_j(x) = ?_{m?j} (x - x_m) / (x_j - x_m)
 * Then: f(x) = ?_j y_j * ?_j(x)
 *
 * L4 (Theorem): Given k distinct points over a field, there exists
 *   a unique polynomial of degree at most k-1 interpolating them.
 *   Proof: Vandermonde matrix is invertible for distinct x_i. */

uint64_t poly_lagrange_basis(int j, const uint64_t* xs,
                              int k, uint64_t x, uint64_t p)
{
    uint64_t num = 1, den = 1;
    for (int m = 0; m < k; m++) {
        if (m == j) continue;
        num = gf_mul(num, gf_sub(x, xs[m], p), p);
        den = gf_mul(den, gf_sub(xs[j], xs[m], p), p);
    }
    uint64_t den_inv = gf_inv(den, p);
    return gf_mul(num, den_inv, p);
}

uint64_t poly_lagrange_interpolate(const uint64_t* xs,
                                    const uint64_t* ys,
                                    int k, uint64_t x_target, uint64_t p)
{
    if (!xs || !ys || k < 1) return 0;
    uint64_t result = 0;
    for (int j = 0; j < k; j++) {
        uint64_t basis = poly_lagrange_basis(j, xs, k, x_target, p);
        uint64_t term = gf_mul(ys[j] % p, basis, p);
        result = gf_add(result, term, p);
    }
    return result;
}

uint64_t poly_lagrange_interpolate_at_zero(const uint64_t* xs,
                                             const uint64_t* ys,
                                             int k, uint64_t p)
{
    /* Optimized Lagrange interpolation at x=0 (the secret).
     * ?_j(0) = ?_{m?j} (-x_m) / (x_j - x_m) = ?_{m?j} x_m/(x_m - x_j)
     * This is the secret reconstruction formula in Shamir's scheme. */
    if (!xs || !ys || k < 1) return 0;
    uint64_t result = 0;
    for (int j = 0; j < k; j++) {
        uint64_t num = 1, den = 1;
        for (int m = 0; m < k; m++) {
            if (m == j) continue;
            num = gf_mul(num, gf_neg(xs[m], p), p);
            den = gf_mul(den, gf_sub(xs[j], xs[m], p), p);
        }
        uint64_t den_inv = gf_inv(den, p);
        uint64_t basis = gf_mul(num, den_inv, p);
        result = gf_add(result, gf_mul(ys[j] % p, basis, p), p);
    }
    return result;
}

/* ?? Polynomial Arithmetic ?????????????????????????????????????? */

GFPolynomial* poly_add(const GFPolynomial* a, const GFPolynomial* b)
{
    if (!a || !b) return NULL;
    int max_deg = (a->degree > b->degree) ? a->degree : b->degree;
    GFPolynomial* res = poly_create(max_deg, a->p);
    if (!res) return NULL;
    for (int i = 0; i <= max_deg; i++) {
        uint64_t ca = (i <= a->degree) ? a->coeffs[i] : 0;
        uint64_t cb = (i <= b->degree) ? b->coeffs[i] : 0;
        res->coeffs[i] = gf_add(ca, cb, a->p);
    }
    poly_trim(res);
    return res;
}

GFPolynomial* poly_sub(const GFPolynomial* a, const GFPolynomial* b)
{
    if (!a || !b) return NULL;
    int max_deg = (a->degree > b->degree) ? a->degree : b->degree;
    GFPolynomial* res = poly_create(max_deg, a->p);
    if (!res) return NULL;
    for (int i = 0; i <= max_deg; i++) {
        uint64_t ca = (i <= a->degree) ? a->coeffs[i] : 0;
        uint64_t cb = (i <= b->degree) ? b->coeffs[i] : 0;
        res->coeffs[i] = gf_sub(ca, cb, a->p);
    }
    poly_trim(res);
    return res;
}

GFPolynomial* poly_mul(const GFPolynomial* a, const GFPolynomial* b)
{
    if (!a || !b) return NULL;
    if (poly_is_zero(a) || poly_is_zero(b))
        return poly_create(0, a->p);
    int res_deg = a->degree + b->degree;
    GFPolynomial* res = poly_create(res_deg, a->p);
    if (!res) return NULL;
    for (int i = 0; i <= a->degree; i++) {
        for (int j = 0; j <= b->degree; j++) {
            uint64_t term = gf_mul(a->coeffs[i], b->coeffs[j], a->p);
            res->coeffs[i + j] = gf_add(res->coeffs[i + j], term, a->p);
        }
    }
    poly_trim(res);
    return res;
}

GFPolynomial* poly_scalar_mul(const GFPolynomial* a, uint64_t scalar)
{
    if (!a) return NULL;
    GFPolynomial* res = poly_create(a->degree, a->p);
    if (!res) return NULL;
    for (int i = 0; i <= a->degree; i++)
        res->coeffs[i] = gf_mul(a->coeffs[i], scalar, a->p);
    poly_trim(res);
    return res;
}

GFPolynomial* poly_div_quotient(const GFPolynomial* a, const GFPolynomial* b)
{
    /* Polynomial long division: compute quotient q where a = b*q + r,
     * with deg(r) < deg(b). Returns quotient only. */
    if (!a || !b || poly_is_zero(b)) return NULL;
    GFPolynomial* q = poly_create(a->degree, a->p);
    if (!q) return NULL;
    GFPolynomial* r = poly_clone(a);
    if (!r) { poly_free(q); return NULL; }

    uint64_t lead_inv = gf_inv(poly_get_coeff(b, b->degree), a->p);
    if (lead_inv == 0) { poly_free(q); poly_free(r); return NULL; }

    while (r->degree >= b->degree && !poly_is_zero(r)) {
        int deg_diff = r->degree - b->degree;
        uint64_t factor = gf_mul(r->coeffs[r->degree], lead_inv, a->p);
        q->coeffs[deg_diff] = gf_add(q->coeffs[deg_diff], factor, a->p);

        for (int i = 0; i <= b->degree; i++) {
            uint64_t sub_term = gf_mul(b->coeffs[i], factor, a->p);
            r->coeffs[i + deg_diff] = gf_sub(r->coeffs[i + deg_diff],
                                              sub_term, a->p);
        }
        poly_trim(r);
    }
    poly_free(r);
    poly_trim(q);
    return q;
}

GFPolynomial* poly_derivative(const GFPolynomial* poly)
{
    /* Formal derivative: if f(x) = ? a_i x^i,
     * then f'(x) = ? i*a_i x^{i-1} over GF(p) */
    if (!poly || poly->degree == 0)
        return poly_create(0, poly ? poly->p : 0);
    GFPolynomial* deriv = poly_create(poly->degree - 1, poly->p);
    if (!deriv) return NULL;
    for (int i = 1; i <= poly->degree; i++) {
        deriv->coeffs[i - 1] = gf_mul(poly->coeffs[i], (uint64_t)i, poly->p);
    }
    poly_trim(deriv);
    return deriv;
}

/* ?? Utility ???????????????????????????????????????????????????? */

void poly_print(const GFPolynomial* poly)
{
    if (!poly) { printf("NULL\n"); return; }
    printf("f(x) = ");
    int first = 1;
    for (int i = poly->degree; i >= 0; i--) {
        uint64_t c = poly->coeffs[i];
        if (c == 0 && i > 0) continue;
        if (!first) printf(" + ");
        if (i == 0) printf("%llu", (unsigned long long)c);
        else if (i == 1) printf("%llu*x", (unsigned long long)c);
        else printf("%llu*x^%d", (unsigned long long)c, i);
        first = 0;
    }
    if (first) printf("0");
    printf("  (mod %llu)\n", (unsigned long long)poly->p);
}

void poly_print_short(const GFPolynomial* poly)
{
    if (!poly) { printf("NULL"); return; }
    printf("deg=%d [", poly->degree);
    for (int i = 0; i <= poly->degree && i < 5; i++)
        printf("%llu%s", (unsigned long long)poly->coeffs[i],
               i < poly->degree ? "," : "");
    if (poly->degree >= 5) printf("...");
    printf("] mod %llu", (unsigned long long)poly->p);
}

int poly_compare(const GFPolynomial* a, const GFPolynomial* b)
{
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    int da = poly_degree_after_trim((GFPolynomial*)a);
    int db = poly_degree_after_trim((GFPolynomial*)b);
    if (da != db) return (da > db) ? 1 : -1;
    for (int i = da; i >= 0; i--) {
        uint64_t ca = a->coeffs[i] % a->p;
        uint64_t cb = b->coeffs[i] % b->p;
        if (ca != cb) return (ca > cb) ? 1 : -1;
    }
    return 0;
}

int poly_degree_after_trim(const GFPolynomial* poly)
{
    if (!poly) return -1;
    int deg = poly->degree;
    while (deg > 0 && poly->coeffs[deg] == 0) deg--;
    return deg;
}
