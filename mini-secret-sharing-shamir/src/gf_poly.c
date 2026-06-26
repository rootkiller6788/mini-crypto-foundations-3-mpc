/*
 * gf_poly.c - Finite Field Arithmetic & Polynomials over GF(p)
 * Complete implementation for Shamir's Secret Sharing Scheme.
 * L1: GF(p) field, polynomial ring, degree, monic polynomial
 * L2: modular arithmetic, Horner evaluation, GCD, modular inverse
 * L3: Barrett reduction, Montgomery form, polynomial division, CRT  
 * L4: Fermat Little Theorem, Euler Criterion, Bezout Identity
 * L5: Miller-Rabin (deterministic <2^64), Tonelli-Shanks sqrt,
 *     Extended Euclidean, Montgomery multiplication (CIOS)
 * Ref: Shoup (2008), Knuth TAOCP Vol 2, Crandall-Pomerance (2005)
 * Courses: MIT 6.875, Stanford CS355, CMU 15-855, Princeton COS 551
 */
#include "gf_poly.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>

/* PRNG - non-cryptographic, for testing only */
static uint64_t gf_rand64(void) {
    uint64_t r = 0;
    for (int i = 0; i < 4; i++)
        r = (r << 15) ^ ((uint64_t)rand() & 0x7FFFULL);
    r ^= ((uint64_t)rand() << 30);
    return r;
}
static int gf_seeded = 0;
static void gf_ensure_seed(void) {
    if (!gf_seeded) { srand((unsigned)time(NULL)); gf_seeded = 1; }
}
/* Internal: multiplication and exponentiation for Miller-Rabin */
static GFPrime mmul64(GFPrime a, GFPrime b, GFPrime m) {
    unsigned __int128 p = (unsigned __int128)a * (unsigned __int128)b;
    return (GFPrime)(p % (unsigned __int128)m);
}
static GFPrime mpow64(GFPrime b, GFPrime e, GFPrime m) {
    GFPrime r = 1; b = b % m;
    while (e) { if (e & 1) r = mmul64(r, b, m); b = mmul64(b, b, m); e >>= 1; }
    return r;
}
bool gf_is_prime(GFPrime n) {
    if (n < 2) return false;
    if (n == 2 || n == 3) return true;
    if ((n & 1) == 0) return false;
    /* Write n-1 = d * 2^s with d odd */
    GFPrime d = n - 1;
    int s = 0;
    while ((d & 1) == 0) { d >>= 1; s++; }
    /* Deterministic bases for n < 2^64 (Jaeschke 1993, Jiang & Deng 2014) */
    static const GFPrime bases[] = {2,325,9375,28178,450775,9780504,1795265022};
    for (int i = 0; i < 7; i++) {
        GFPrime a = bases[i] % n;
        if (a == 0) continue;
        GFPrime x = mpow64(a, d, n);
        if (x == 1 || x == n - 1) continue;
        int composite = 1;
        for (int r = 0; r < s - 1; r++) {
            x = mmul64(x, x, n);
            if (x == n - 1) { composite = 0; break; }
            if (x == 1) return false;
        }
        if (composite) return false;
    }
    return true;
}

GFPrime gf_find_next_prime(GFPrime min_val) {
    if (min_val < 2) return 2;
    if ((min_val & 1) == 0) min_val++;
    GFPrime limit = ((GFPrime)1 << 32);
    while (min_val < limit) {
        if (gf_is_prime(min_val)) return min_val;
        min_val += 2;
    }
    return 0;
}

/* GF(p) Core Arithmetic */
GFElem gf_add(GFElem a, GFElem b, GFPrime p) {
    return (a >= p - b) ? a - (p - b) : a + b;
}

GFElem gf_sub(GFElem a, GFElem b, GFPrime p) {
    return (a >= b) ? a - b : p - (b - a);
}

GFElem gf_neg(GFElem a, GFPrime p) {
    return (a == 0) ? 0 : p - a;
}

GFElem gf_mul(GFElem a, GFElem b, GFPrime p) {
    unsigned __int128 prod = (unsigned __int128)a * (unsigned __int128)b;
    return (GFElem)(prod % (unsigned __int128)p);
}
GFElem gf_inv(GFElem a, GFPrime p) {
    /* Extended Euclidean Algorithm for modular inverse.
     * Bezout: for coprime a,p, exist x,y: a*x + p*y = 1.
     * Then x = a^{-1} mod p. Complexity: O(log min(a,p)).
     */
    if (a == 0 || p <= 1) return 0;
    a = a % p;
    long long t = 0, newt = 1;
    GFPrime r = p, newr = a;
    while (newr != 0) {
        GFPrime q = r / newr;
        long long tmp_t = newt;
        newt = t - (long long)q * newt;
        t = tmp_t;
        GFPrime tmp_r = newr;
        newr = r - q * newr;
        r = tmp_r;
    }
    if (r != 1) return 0;
    if (t < 0) return (GFElem)((long long)p + t);
    return (GFElem)t;
}

GFElem gf_div(GFElem a, GFElem b, GFPrime p) {
    if (b == 0) return 0;
    return gf_mul(a, gf_inv(b, p), p);
}

GFElem gf_pow(GFElem a, GFElem e, GFPrime p) {
    if (e == 0) return 1;
    if (a == 0) return 0;
    GFElem result = 1, base = a, exp = e;
    while (exp > 0) {
        if (exp & 1) result = gf_mul(result, base, p);
        base = gf_mul(base, base, p);
        exp >>= 1;
    }
    return result;
}

int gf_legendre(GFElem a, GFPrime p) {
    /* Euler's Criterion: (a|p) = a^{(p-1)/2} mod p */
    if (a % p == 0) return 0;
    GFElem r = gf_pow(a, (p - 1) / 2, p);
    return (r == 1) ? 1 : -1;
}

GFElem gf_sqrt(GFElem a, GFPrime p) {
    /* Tonelli-Shanks algorithm for modular square roots.
     * Finds r: r^2 = a (mod p), for odd prime p.
     */
    if (a == 0) return 0;
    if (p == 2) return a;
    if (gf_legendre(a, p) != 1) return 0;
    GFPrime Q = p - 1; int S = 0;
    while ((Q & 1) == 0) { Q >>= 1; S++; }
    GFElem z = 2;
    while (gf_legendre(z, p) != -1) z++;
    GFElem M = (GFElem)S;
    GFElem c = gf_pow(z, Q, p);
    GFElem t = gf_pow(a, Q, p);
    GFElem R = gf_pow(a, (Q + 1) / 2, p);
    while (t != 0 && t != 1) {
        GFElem tp = t; int i = 0;
        while (i < (int)M) { if (tp == 1) break; tp = gf_mul(tp, tp, p); i++; }
        if (i == (int)M) return 0;
        GFElem b = c;
        for (GFElem j = 0; j < M - (GFElem)i - 1; j++) b = gf_mul(b, b, p);
        M = (GFElem)i; c = gf_mul(b, b, p);
        t = gf_mul(t, c, p); R = gf_mul(R, b, p);
    }
    return (t == 1) ? R : 0;
}

/* Barrett Reduction — replaces division with multiply+shift */
BarrettContext barrett_init(GFPrime p) {
    BarrettContext ctx; ctx.p = p; ctx.k = 0;
    GFPrime tmp = p;
    while (tmp > 0) { ctx.k++; tmp >>= 1; }
    unsigned __int128 num = ((unsigned __int128)1 << (2 * ctx.k));
    ctx.mu = (uint64_t)(num / (unsigned __int128)p);
    return ctx;
}

GFElem barrett_reduce(BarrettContext *ctx, uint64_t x_hi, uint64_t x_lo) {
    if (ctx->p == 0) return 0;
    if (x_hi == 0 && x_lo < ctx->p) return x_lo;
    uint64_t xs_hi;
    if (ctx->k > 1)
        xs_hi = (x_hi << (64-(ctx->k-1))) | (x_lo >> (ctx->k-1));
    else xs_hi = x_hi;
    unsigned __int128 prod = (unsigned __int128)xs_hi * (unsigned __int128)ctx->mu;
    uint64_t q = (uint64_t)(prod >> (ctx->k + 1));
    unsigned __int128 xf = ((unsigned __int128)x_hi << 64) | x_lo;
    unsigned __int128 qp = (unsigned __int128)q * (unsigned __int128)ctx->p;
    uint64_t r = (uint64_t)(xf - qp);
    while (r >= ctx->p) r -= ctx->p;
    return r;
}

/* Montgomery Multiplication — avoids division entirely */
static uint64_t minv64(uint64_t a) {
    uint64_t x = 1;
    for (int i = 0; i < 5; i++) x = x * (2 - a * x);
    return x;
}

MontgomeryContext montgomery_init(GFPrime p) {
    MontgomeryContext ctx; ctx.p = p;
    ctx.p_inv = (uint64_t)(-(long long)minv64((uint64_t)p));
    if (p >= 65) ctx.r_inv = gf_pow(2, p - 1 - 64, p);
    else { ctx.r_inv = 1;
        for (GFPrime i = 0; i < 64; i++)
            ctx.r_inv = gf_mul(ctx.r_inv, (p+1)/2, p); }
    unsigned __int128 r2 = ((unsigned __int128)1 << 64) % (unsigned __int128)p;
    ctx.r_sq = (uint64_t)((r2 * r2) % (unsigned __int128)p);
    return ctx;
}

GFElem montgomery_to(GFElem a, MontgomeryContext *ctx) {
    unsigned __int128 Rm = ((unsigned __int128)1 << 64) % (unsigned __int128)ctx->p;
    return gf_mul(a, (GFElem)Rm, ctx->p);
}

GFElem montgomery_from(GFElem x, MontgomeryContext *ctx) {
    return gf_mul(x, ctx->r_inv, ctx->p);
}

GFElem montgomery_mul(GFElem aR, GFElem bR, MontgomeryContext *ctx) {
    unsigned __int128 T = (unsigned __int128)aR * (unsigned __int128)bR;
    uint64_t m = (uint64_t)T * ctx->p_inv;
    unsigned __int128 mp = (unsigned __int128)m * (unsigned __int128)ctx->p;
    unsigned __int128 U128 = T + mp;
    uint64_t U = (uint64_t)(U128 >> 64);
    if (U >= ctx->p) U -= ctx->p;
    return U;
}

/* =================================================================
 * Polynomial Operations over GF(p)
 *
 * Representation: coeffs[i] = coefficient of x^i.
 * Degree = index of highest non-zero coefficient.
 * Zero polynomial: degree=0, coeffs[0]=0.
 *
 * (GF(p)[x], +, *) is a Euclidean domain:
 *   - Unique division with remainder
 *   - Well-defined GCD
 *   - Unique factorization into irreducibles
 * ================================================================= */

GFPoly* gf_poly_create(const GFElem *coeffs, int len, GFPrime p) {
    if (!coeffs || len <= 0) {
        GFPoly *z = (GFPoly*)malloc(sizeof(GFPoly));
        if (!z) return NULL;
        z->coeffs = (GFElem*)malloc(sizeof(GFElem));
        if (!z->coeffs) { free(z); return NULL; }
        z->coeffs[0] = 0; z->degree = 0; z->p = p;
        return z;
    }
    int deg = len - 1;
    while (deg > 0 && (coeffs[deg] % p) == 0) deg--;
    GFPoly *poly = (GFPoly*)malloc(sizeof(GFPoly));
    if (!poly) return NULL;
    poly->coeffs = (GFElem*)malloc(((size_t)deg + 1) * sizeof(GFElem));
    if (!poly->coeffs) { free(poly); return NULL; }
    for (int i = 0; i <= deg; i++) poly->coeffs[i] = coeffs[i] % p;
    poly->degree = deg; poly->p = p;
    return poly;
}

GFPoly* gf_poly_random(int degree, GFElem secret, GFPrime p) {
    /* Core of Shamir's Deal phase.
     * f(x) = secret + a1*x + a2*x^2 + ... + ad*x^d
     * Random coefficients provide information-theoretic hiding.
     * Any d+1 points determine f; any d points reveal nothing about secret.
     */
    gf_ensure_seed();
    GFPoly *poly = (GFPoly*)malloc(sizeof(GFPoly));
    if (!poly) return NULL;
    poly->coeffs = (GFElem*)malloc(((size_t)degree + 1) * sizeof(GFElem));
    if (!poly->coeffs) { free(poly); return NULL; }
    poly->degree = degree; poly->p = p;
    poly->coeffs[0] = secret % p;
    for (int i = 1; i <= degree; i++) poly->coeffs[i] = gf_rand64() % p;
    if (degree > 0 && poly->coeffs[degree] == 0)
        poly->coeffs[degree] = 1 + (gf_rand64() % (p - 1));
    return poly;
}

GFPoly* gf_poly_copy(const GFPoly *poly) {
    if (!poly) return NULL;
    GFPoly *c = (GFPoly*)malloc(sizeof(GFPoly));
    if (!c) return NULL;
    c->degree = poly->degree; c->p = poly->p;
    c->coeffs = (GFElem*)malloc(((size_t)poly->degree + 1) * sizeof(GFElem));
    if (!c->coeffs) { free(c); return NULL; }
    for (int i = 0; i <= poly->degree; i++) c->coeffs[i] = poly->coeffs[i];
    return c;
}

void gf_poly_free(GFPoly *poly) {
    if (poly) { free(poly->coeffs); free(poly); }
}

GFElem gf_poly_eval(const GFPoly *poly, GFElem x) {
    /* Horner's Method: O(deg) optimal sequential evaluation.
     * f(x) = a0 + x*(a1 + x*(a2 + ... + x*an)...)
     * Known to Qin Jiushao (1247), Newton (1669), Horner (1819).
     */
    if (!poly || poly->degree < 0) return 0;
    GFElem result = poly->coeffs[poly->degree];
    for (int i = poly->degree - 1; i >= 0; i--)
        result = gf_add(gf_mul(result, x, poly->p), poly->coeffs[i], poly->p);
    return result;
}

void gf_poly_multi_eval(const GFPoly *poly, const GFElem *xs,
                         GFElem *ys, int n) {
    for (int i = 0; i < n; i++) ys[i] = gf_poly_eval(poly, xs[i]);
}

bool gf_poly_is_zero(const GFPoly *poly) {
    return !poly || (poly->degree == 0 && poly->coeffs[0] == 0);
}

GFPoly* gf_poly_add(const GFPoly *f, const GFPoly *g) {
    int maxd = (f->degree > g->degree) ? f->degree : g->degree;
    int mind = (f->degree < g->degree) ? f->degree : g->degree;
    const GFPoly *larger = (f->degree >= g->degree) ? f : g;
    GFElem *c = (GFElem*)calloc(((size_t)maxd + 1), sizeof(GFElem));
    if (!c) return NULL;
    for (int i = 0; i <= mind; i++)
        c[i] = gf_add(f->coeffs[i], g->coeffs[i], f->p);
    for (int i = mind + 1; i <= maxd; i++) c[i] = larger->coeffs[i];
    GFPoly *r = gf_poly_create(c, maxd + 1, f->p);
    free(c); return r;
}
GFPoly* gf_poly_sub(const GFPoly *f, const GFPoly *g) {
    int maxd = (f->degree > g->degree) ? f->degree : g->degree;
    int mind = (f->degree < g->degree) ? f->degree : g->degree;
    GFElem *c = (GFElem*)calloc(((size_t)maxd + 1), sizeof(GFElem));
    if (!c) return NULL;
    for (int i = 0; i <= mind; i++)
        c[i] = gf_sub(f->coeffs[i], g->coeffs[i], f->p);
    for (int i = mind + 1; i <= maxd; i++) {
        if (f->degree >= g->degree) c[i] = f->coeffs[i];
        else c[i] = gf_neg(g->coeffs[i], f->p);
    }
    GFPoly *r = gf_poly_create(c, maxd + 1, f->p);
    free(c); return r;
}

GFPoly* gf_poly_mul(const GFPoly *f, const GFPoly *g) {
    /* Naive convolution: (f*g)[k] = sum f[i]*g[k-i]. O(deg(f)*deg(g)). */
    int rd = f->degree + g->degree;
    GFElem *c = (GFElem*)calloc(((size_t)rd + 1), sizeof(GFElem));
    if (!c) return NULL;
    for (int i = 0; i <= f->degree; i++) {
        if (f->coeffs[i] == 0) continue;
        for (int j = 0; j <= g->degree; j++)
            c[i + j] = gf_add(c[i + j],
                gf_mul(f->coeffs[i], g->coeffs[j], f->p), f->p);
    }
    GFPoly *r = gf_poly_create(c, rd + 1, f->p);
    free(c); return r;
}

GFPoly* gf_poly_scale(const GFPoly *f, GFElem scalar) {
    GFElem *c = (GFElem*)malloc(((size_t)f->degree + 1) * sizeof(GFElem));
    if (!c) return NULL;
    for (int i = 0; i <= f->degree; i++)
        c[i] = gf_mul(f->coeffs[i], scalar, f->p);
    GFPoly *r = gf_poly_create(c, f->degree + 1, f->p);
    free(c); return r;
}

GFPoly* gf_poly_div_rem(const GFPoly *f, const GFPoly *g, GFPoly **remainder) {
    /* Polynomial long division over GF(p).
     * Division Algorithm: for f,g != 0, exist unique q,r with f=q*g+r, deg(r)<deg(g).
     */
    if (gf_poly_is_zero(g)) { if (remainder) *remainder = NULL; return NULL; }
    if (f->degree < g->degree) {
        GFElem z[] = {0};
        GFPoly *q = gf_poly_create(z, 1, f->p);
        GFPoly *r = gf_poly_copy(f);
        if (remainder) *remainder = r; else gf_poly_free(r);
        return q;
    }
    int qd = f->degree - g->degree;
    GFElem *qc = (GFElem*)calloc(((size_t)qd + 1), sizeof(GFElem));
    if (!qc) { if (remainder) *remainder = NULL; return NULL; }
    GFElem *rc = (GFElem*)malloc(((size_t)f->degree + 1) * sizeof(GFElem));
    if (!rc) { free(qc); if (remainder) *remainder = NULL; return NULL; }
    for (int i = 0; i <= f->degree; i++) rc[i] = f->coeffs[i];
    int rd_cur = f->degree;
    GFElem gl_inv = gf_inv(g->coeffs[g->degree], f->p);
    for (int i = qd; i >= 0; i--) {
        if (rd_cur - i < g->degree) break;
        GFElem r_lead = rc[rd_cur];
        if (r_lead == 0) { rd_cur--; i++; continue; }
        GFElem qc_i = gf_mul(r_lead, gl_inv, f->p);
        qc[i] = qc_i;
        for (int j = 0; j <= g->degree; j++)
            rc[i + j] = gf_sub(rc[i + j],
                gf_mul(qc_i, g->coeffs[j], f->p), f->p);
        rd_cur--;
    }
    GFPoly *q = gf_poly_create(qc, qd + 1, f->p); free(qc);
    while (rd_cur > 0 && rc[rd_cur] == 0) rd_cur--;
    GFPoly *r = gf_poly_create(rc, rd_cur + 1, f->p); free(rc);
    if (remainder) *remainder = r; else gf_poly_free(r);
    return q;
}

GFPoly* gf_poly_gcd(const GFPoly *f, const GFPoly *g) {
    /* Euclidean algorithm: gcd(f,g) = gcd(g, f mod g).
     * Returns monic polynomial. */
    GFPoly *a = gf_poly_copy(f), *b = gf_poly_copy(g);
    if (!a || !b) { gf_poly_free(a); gf_poly_free(b); return NULL; }
    while (!gf_poly_is_zero(b)) {
        GFPoly *rem, *quot = gf_poly_div_rem(a, b, &rem);
        gf_poly_free(quot); gf_poly_free(a);
        a = b; b = rem;
    }
    if (!gf_poly_is_zero(a)) {
        GFElem lead = a->coeffs[a->degree];
        if (lead != 1) {
            GFElem inv = gf_inv(lead, a->p);
            for (int i = 0; i <= a->degree; i++)
                a->coeffs[i] = gf_mul(a->coeffs[i], inv, a->p);
        }
    }
    gf_poly_free(b); return a;
}
GFPoly* gf_poly_xgcd(const GFPoly *f, const GFPoly *g, GFPoly **s, GFPoly **t) {
    /* Extended Euclidean: find s,t with s*f + t*g = gcd(f,g).
     * Essential for Reed-Solomon decoding and polynomial CRT. */
    GFElem one[] = {1}, zero[] = {0};
    GFPoly *old_s = gf_poly_create(one, 1, f->p);
    GFPoly *old_t = gf_poly_create(zero, 1, f->p);
    GFPoly *s_cur = gf_poly_create(zero, 1, f->p);
    GFPoly *t_cur = gf_poly_create(one, 1, f->p);
    GFPoly *a = gf_poly_copy(f), *b = gf_poly_copy(g);
    while (!gf_poly_is_zero(b)) {
        GFPoly *rem, *quot = gf_poly_div_rem(a, b, &rem);
        if (!quot) break;
        GFPoly *qs = gf_poly_mul(quot, s_cur);
        GFPoly *s_new = gf_poly_sub(old_s, qs); gf_poly_free(qs);
        GFPoly *qt = gf_poly_mul(quot, t_cur);
        GFPoly *t_new = gf_poly_sub(old_t, qt); gf_poly_free(qt);
        gf_poly_free(old_s); old_s = s_cur; s_cur = s_new;
        gf_poly_free(old_t); old_t = t_cur; t_cur = t_new;
        gf_poly_free(quot); gf_poly_free(a); a = b; b = rem;
    }
    if (!gf_poly_is_zero(a)) {
        GFElem lead = a->coeffs[a->degree];
        if (lead != 1) {
            GFElem inv = gf_inv(lead, a->p);
            GFPoly *asc = gf_poly_scale(a, inv);
            GFPoly *ssc = gf_poly_scale(old_s, inv);
            GFPoly *tsc = gf_poly_scale(old_t, inv);
            gf_poly_free(a); a = asc;
            gf_poly_free(old_s); old_s = ssc;
            gf_poly_free(old_t); old_t = tsc;
        }
    }
    gf_poly_free(b); gf_poly_free(s_cur); gf_poly_free(t_cur);
    if (s) *s = old_s; else gf_poly_free(old_s);
    if (t) *t = old_t; else gf_poly_free(old_t);
    return a;
}

GFPoly* gf_poly_derivative(const GFPoly *poly) {
    /* Formal derivative: d/dx sum(a_i*x^i) = sum(i*a_i*x^{i-1}).
     * In char p: (x^p)' = p*x^{p-1} = 0. Frobenius map has derivative 0. */
    if (poly->degree == 0) {
        GFElem z[] = {0}; return gf_poly_create(z, 1, poly->p);
    }
    GFElem *c = (GFElem*)malloc(((size_t)poly->degree) * sizeof(GFElem));
    if (!c) return NULL;
    for (int i = 1; i <= poly->degree; i++)
        c[i - 1] = gf_mul(poly->coeffs[i], ((GFElem)i) % poly->p, poly->p);
    GFPoly *r = gf_poly_create(c, poly->degree, poly->p);
    free(c); return r;
}

GFPoly* gf_poly_compose(const GFPoly *f, const GFPoly *g) {
    /* Composition: (f o g)(x) = f(g(x)). Horner-based. */
    if (gf_poly_is_zero(f)) {
        GFElem z[] = {0}; return gf_poly_create(z, 1, g->p);
    }
    GFElem c[] = {f->coeffs[f->degree]};
    GFPoly *result = gf_poly_create(c, 1, g->p);
    if (!result) return NULL;
    for (int i = f->degree - 1; i >= 0; i--) {
        GFPoly *mg = gf_poly_mul(result, g); gf_poly_free(result);
        GFElem ac[] = {f->coeffs[i]};
        GFPoly *term = gf_poly_create(ac, 1, g->p);
        if (!term) { gf_poly_free(mg); return NULL; }
        result = gf_poly_add(mg, term);
        gf_poly_free(mg); gf_poly_free(term);
    }
    return result;
}

GFElem* gf_poly_find_roots(const GFPoly *poly, int *n_roots) {
    /* Exhaustive search over GF(p). Factor Theorem: (x-a)|f iff f(a)=0. */
    *n_roots = 0;
    if (!poly || poly->degree == 0) return (GFElem*)malloc(sizeof(GFElem));
    GFElem *roots = (GFElem*)malloc(((size_t)poly->degree) * sizeof(GFElem));
    if (!roots) return NULL;
    for (GFElem x = 0; x < poly->p && *n_roots < poly->degree; x++)
        if (gf_poly_eval(poly, x) == 0) roots[(*n_roots)++] = x;
    return roots;
}

GFPoly* gf_poly_shift(const GFPoly *poly, GFElem c) {
    /* f(x+c) via Taylor: sum f^{(k)}(c)/k! * x^k */
    GFElem *nc = (GFElem*)calloc(((size_t)poly->degree + 1), sizeof(GFElem));
    if (!nc) return NULL;
    GFPoly *cur = gf_poly_copy(poly);
    if (!cur) { free(nc); return NULL; }
    for (int k = 0; k <= poly->degree; k++) {
        GFElem val = gf_poly_eval(cur, c);
        GFElem kf = 1;
        for (GFElem j = 2; j <= (GFElem)k; j++)
            kf = gf_mul(kf, j, poly->p);
        nc[k] = gf_mul(val, gf_inv(kf, poly->p), poly->p);
        GFPoly *deriv = gf_poly_derivative(cur);
        gf_poly_free(cur); cur = deriv;
        if (gf_poly_is_zero(cur)) break;
    }
    gf_poly_free(cur);
    GFPoly *r = gf_poly_create(nc, poly->degree + 1, poly->p);
    free(nc); return r;
}
void gf_poly_print(const char *varname, const GFPoly *poly) {
    if (!poly) { printf("NULL\n"); return; }
    printf("%s(x) = ", varname);
    if (poly->degree == 0 && poly->coeffs[0] == 0) {
        printf("0\n"); return;
    }
    int first = 1;
    for (int i = poly->degree; i >= 0; i--) {
        if (poly->coeffs[i] == 0 && poly->degree > 0 && i > 0) continue;
        if (!first) printf(" + ");
        first = 0;
        if (i == 0) printf("%llu", (unsigned long long)poly->coeffs[i]);
        else {
            if (poly->coeffs[i] != 1)
                printf("%llu*", (unsigned long long)poly->coeffs[i]);
            printf("%s", varname);
            if (i > 1) printf("^%d", i);
        }
    }
    if (first) printf("0");
    printf("  (mod %llu)\n", (unsigned long long)poly->p);
}

/* =================================================================
 * Utility Functions
 * ================================================================= */

GFElem gf_random_elem(GFPrime p) {
    gf_ensure_seed();
    return gf_rand64() % p;
}

void gf_random_distinct_nonzero(GFElem *out, int n, GFPrime p) {
    /* Generate n distinct non-zero random elements via rejection sampling. */
    gf_ensure_seed();
    for (int i = 0; i < n; i++) {
        int ok;
        do {
            ok = 1;
            out[i] = 1 + (gf_rand64() % (p - 1));
            for (int j = 0; j < i; j++)
                if (out[i] == out[j]) { ok = 0; break; }
        } while (!ok);
    }
}

GFElem gf_primitive_root(GFPrime p) {
    /* Find generator of cyclic group GF(p)* of order p-1.
     * g is primitive iff g^{(p-1)/q} != 1 for all prime q|p-1.
     * Used in NTT, Diffie-Hellman, ElGamal, Schnorr. */
    if (p == 2) return 1;
    GFPrime phi = p - 1, factors[64]; int nf = 0;
    GFPrime tmp = phi;
    for (GFPrime d = 2; d * d <= tmp; d++) {
        if (tmp % d == 0) {
            factors[nf++] = d;
            while (tmp % d == 0) tmp /= d;
        }
    }
    if (tmp > 1) factors[nf++] = tmp;
    for (GFElem g = 2; g < p; g++) {
        int is_gen = 1;
        for (int i = 0; i < nf; i++)
            if (gf_pow(g, phi / factors[i], p) == 1) { is_gen = 0; break; }
        if (is_gen) return g;
    }
    return 0;
}

GFPoly* gf_poly_crt(const GFPoly **remainders, const GFPoly **moduli, int k) {
    /* Chinese Remainder Theorem for polynomials.
     * Given r_i and coprime m_i, find f: f = r_i (mod m_i).
     * M = prod(m_i), inv_i = (M/m_i)^{-1} mod m_i, f = sum(r_i * M_i * inv_i). */
    if (k <= 0) return NULL;
    GFElem one[] = {1};
    GFPoly *M = gf_poly_create(one, 1, remainders[0]->p);
    if (!M) return NULL;
    for (int i = 0; i < k; i++) {
        GFPoly *temp = gf_poly_mul(M, moduli[i]);
        gf_poly_free(M); M = temp;
        if (!M) return NULL;
    }
    GFElem z[] = {0};
    GFPoly *f = gf_poly_create(z, 1, remainders[0]->p);
    if (!f) { gf_poly_free(M); return NULL; }
    for (int i = 0; i < k; i++) {
        GFPoly *rem, *Mi = gf_poly_div_rem(M, moduli[i], &rem);
        gf_poly_free(rem);
        if (!Mi) continue;
        GFPoly *ss, *tt;
        GFPoly *d = gf_poly_xgcd(Mi, moduli[i], &ss, &tt);
        gf_poly_free(d); gf_poly_free(tt);
        if (!ss) { gf_poly_free(Mi); continue; }
        GFPoly *rm = gf_poly_mul(remainders[i], Mi);
        GFPoly *term = gf_poly_mul(rm, ss);
        gf_poly_free(rm); gf_poly_free(Mi); gf_poly_free(ss);
        GFPoly *nf = gf_poly_add(f, term);
        gf_poly_free(f); gf_poly_free(term); f = nf;
    }
    GFPoly *rem, *q = gf_poly_div_rem(f, M, &rem);
    gf_poly_free(f); gf_poly_free(M); gf_poly_free(q);
    return rem;
}
