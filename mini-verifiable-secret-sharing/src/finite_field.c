/*
 * finite_field.c ? Finite Field Arithmetic GF(p)
 *
 * Complete implementation of arithmetic in the prime field GF(p).
 *
 * Knowledge coverage:
 *   L1: GF(p) field definition, field axioms
 *   L2: Modular arithmetic, cyclic group Z_p*
 *   L3: Extended Euclidean Algorithm, Fermat's Little Theorem,
 *       Euler's criterion, Legendre symbol
 *   L4: Chinese Remainder Theorem, Carmichael function
 *   L5: Miller-Rabin primality testing, Tonelli-Shanks sqrt,
 *       safe prime generation
 *
 * Reference: Shoup ?2, Menezes-Vanstone-Oorschot ?2.4, Knuth ?4.5
 * Courses: MIT 6.875, Stanford CS255, Berkeley CS276
 */

#include "finite_field.h"
#include <stdio.h>
#include <string.h>
#include <time.h>

int gf_init(GFElement* a, uint64_t value, uint64_t p)
{
    if (!a) return VSS_ERR_NULL_POINTER;
    if (p < 2) return VSS_ERR_PRIME_TOO_SMALL;
    a->value = value % p;
    a->p = p;
    return VSS_OK;
}

uint64_t gf_mod(uint64_t a, uint64_t p)
{
    if (p == 0) return 0;
    return a % p;
}

uint64_t gf_add(uint64_t a, uint64_t b, uint64_t p)
{
    unsigned __int128 sum = (unsigned __int128)a + (unsigned __int128)b;
    return (uint64_t)(sum % p);
}

uint64_t gf_sub(uint64_t a, uint64_t b, uint64_t p)
{
    if (a >= b) {
        return (a - b) % p;
    } else {
        uint64_t diff = b - a;
        uint64_t r = diff % p;
        if (r == 0) return 0;
        return p - r;
    }
}

uint64_t gf_mul(uint64_t a, uint64_t b, uint64_t p)
{
    unsigned __int128 prod = (unsigned __int128)a * (unsigned __int128)b;
    return (uint64_t)(prod % p);
}

uint64_t gf_neg(uint64_t a, uint64_t p)
{
    if (a == 0) return 0;
    return p - (a % p);
}

int gf_eq(uint64_t a, uint64_t b, uint64_t p)
{
    return (a % p) == (b % p);
}

uint64_t gf_gcd(uint64_t a, uint64_t b)
{
    while (b != 0) {
        uint64_t t = b;
        b = a % b;
        a = t;
    }
    return a;
}

uint64_t gf_gcd_extended(uint64_t a, uint64_t b,
                         int64_t* x, int64_t* y)
{
    if (b == 0) {
        *x = 1;
        *y = 0;
        return a;
    }
    int64_t x1, y1;
    uint64_t g = gf_gcd_extended(b, a % b, &x1, &y1);
    *x = y1;
    *y = x1 - (int64_t)(a / b) * y1;
    return g;
}

uint64_t gf_inv(uint64_t a, uint64_t p)
{
    if (a == 0 || p < 2) return 0;
    int64_t x, y;
    uint64_t g = gf_gcd_extended(a % p, p, &x, &y);
    if (g != 1) return 0;
    if (x < 0) {
        x = ((int64_t)p + (x % (int64_t)p)) % (int64_t)p;
    }
    return (uint64_t)x;
}

int gf_has_inv(uint64_t a, uint64_t p)
{
    if (p < 2) return 0;
    return gf_gcd(a % p, p) == 1;
}

uint64_t gf_pow(uint64_t base, uint64_t exp, uint64_t p)
{
    if (p == 0) return 0;
    uint64_t result = 1 % p;
    uint64_t b = base % p;
    uint64_t e = exp;
    while (e > 0) {
        if (e & 1) {
            unsigned __int128 t = (unsigned __int128)result * (unsigned __int128)b;
            result = (uint64_t)(t % p);
        }
        unsigned __int128 t = (unsigned __int128)b * (unsigned __int128)b;
        b = (uint64_t)(t % p);
        e >>= 1;
    }
    return result;
}

uint64_t gf_pow_safe(uint64_t base, uint64_t exp, uint64_t p)
{
    if (p == 0) return 0;
    uint64_t result = 1 % p;
    uint64_t b = base % p;
    uint64_t e = exp;
    while (e > 0) {
        unsigned __int128 sq = (unsigned __int128)b * (unsigned __int128)b;
        uint64_t b_sq = (uint64_t)(sq % p);
        unsigned __int128 mul = (unsigned __int128)result * (unsigned __int128)b;
        uint64_t r_mul = (uint64_t)(mul % p);
        uint64_t mask = (uint64_t)(-(int64_t)(e & 1));
        result = (r_mul & mask) | (result & ~mask);
        b = b_sq;
        e >>= 1;
    }
    return result;
}

int gf_legendre(uint64_t a, uint64_t p)
{
    if (a % p == 0) return 0;
    uint64_t e = (p - 1) / 2;
    uint64_t result = gf_pow(a % p, e, p);
    if (result == 1) return 1;
    if (result == p - 1) return -1;
    return 0;
}

int gf_is_quadratic_residue(uint64_t a, uint64_t p)
{
    return gf_legendre(a, p) == 1;
}

uint64_t gf_sqrt(uint64_t a, uint64_t p)
{
    if (a == 0) return 0;
    if (p == 2) return a % 2;
    if (gf_legendre(a, p) != 1) return 0;
    uint64_t Q = p - 1;
    int S = 0;
    while ((Q & 1) == 0) {
        Q >>= 1;
        S++;
    }
    uint64_t z = 2;
    while (gf_legendre(z, p) != -1) {
        z++;
        if (z >= p) return 0;
    }
    uint64_t M = S;
    uint64_t c = gf_pow(z, Q, p);
    uint64_t t = gf_pow(a, Q, p);
    uint64_t R = gf_pow(a, (Q + 1) / 2, p);
    while (t != 0 && t != 1) {
        uint64_t t2i = t;
        int i = 0;
        for (i = 1; i < (int)M; i++) {
            t2i = gf_pow(t2i, 2, p);
            if (t2i == 1) break;
        }
        if (i >= (int)M) return 0;
        uint64_t b = gf_pow(c, (uint64_t)1 << (int)(M - i - 1), p);
        M = i;
        c = gf_pow(b, 2, p);
        t = gf_mul(t, c, p);
        R = gf_mul(R, b, p);
    }
    if (t == 0) return 0;
    return R;
}

uint64_t gf_order(uint64_t g, uint64_t p)
{
    if (g % p == 0) return 0;
    uint64_t order = p - 1;
    uint64_t n = p - 1;
    for (uint64_t d = 2; d * d <= n; d++) {
        if (n % d == 0) {
            while (order % d == 0 && gf_pow(g, order / d, p) == 1)
                order /= d;
            while (n % d == 0) n /= d;
        }
    }
    if (n > 1) {
        if (order % n == 0 && gf_pow(g, order / n, p) == 1)
            order /= n;
    }
    return order;
}

int gf_is_generator(uint64_t g, uint64_t p)
{
    if (g % p == 0) return 0;
    if (p < 3) return 1;
    uint64_t n = p - 1;
    for (uint64_t d = 2; d * d <= n; d++) {
        if (n % d == 0) {
            if (gf_pow(g, (p - 1) / d, p) == 1) return 0;
            while (n % d == 0) n /= d;
        }
    }
    if (n > 1) {
        if (gf_pow(g, (p - 1) / n, p) == 1) return 0;
    }
    return 1;
}

uint64_t gf_primitive_root(uint64_t p)
{
    if (p < 3) return 1;
    for (uint64_t g = 2; g < p; g++) {
        if (gf_is_generator(g, p)) return g;
    }
    return 0;
}

int gf_is_prime_naive(uint64_t n)
{
    if (n < 2) return 0;
    if (n == 2) return 1;
    if (n % 2 == 0) return 0;
    for (uint64_t d = 3; d * d <= n; d += 2) {
        if (n % d == 0) return 0;
    }
    return 1;
}

static uint64_t mr_modmul(uint64_t a, uint64_t b, uint64_t m)
{
    unsigned __int128 t = (unsigned __int128)a * (unsigned __int128)b;
    return (uint64_t)(t % m);
}

static int mr_witness(uint64_t a, uint64_t d, uint64_t n)
{
    uint64_t x = gf_pow(a, d, n);
    if (x == 1 || x == n - 1) return 1;
    while (d < n - 1) {
        x = mr_modmul(x, x, n);
        d <<= 1;
        if (x == n - 1) return 1;
        if (x == 1) return 0;
    }
    return 0;
}

int gf_is_prime_miller_rabin(uint64_t n, int rounds)
{
    if (n < 2) return 0;
    if (n == 2) return 1;
    if (n % 2 == 0) return 0;
    uint64_t d = n - 1;
    while ((d & 1) == 0) d >>= 1;
    static const uint64_t bases[] = {2, 3, 5, 7, 11, 13, 17};
    int num_bases = (rounds > 7) ? 7 : rounds;
    if (num_bases < 1) num_bases = 1;
    for (int i = 0; i < num_bases; i++) {
        uint64_t a = bases[i] % n;
        if (a == 0) continue;
        if (!mr_witness(a, d, n)) return 0;
    }
    return 1;
}

int gf_is_safe_prime(uint64_t p, uint64_t* q_out)
{
    if (p < 5) return 0;
    if (p % 2 == 0) return 0;
    if (!gf_is_prime_miller_rabin(p, 7)) return 0;
    uint64_t q = (p - 1) / 2;
    if (!gf_is_prime_miller_rabin(q, 7)) return 0;
    if (q_out) *q_out = q;
    return 1;
}

uint64_t gf_next_prime(uint64_t n)
{
    if (n < 2) return 2;
    uint64_t candidate = n + 1;
    if (candidate % 2 == 0) candidate++;
    while (!gf_is_prime_miller_rabin(candidate, 5)) {
        candidate += 2;
    }
    return candidate;
}

uint64_t gf_random_prime(int bits)
{
    if (bits < 2) return 2;
    if (bits > 32) bits = 32;
    static int seeded = 0;
    if (!seeded) { srand((unsigned)time(NULL)); seeded = 1; }
    uint64_t min_val = (uint64_t)1 << (bits - 1);
    uint64_t max_val = ((uint64_t)1 << bits) - 1;
    for (int attempts = 0; attempts < 10000; attempts++) {
        uint64_t candidate = min_val + (rand() % (max_val - min_val + 1));
        candidate |= 1;
        if (gf_is_prime_miller_rabin(candidate, 5))
            return candidate;
    }
    return 0;
}

uint64_t gf_random_mod(uint64_t p)
{
    static int seeded = 0;
    if (!seeded) { srand((unsigned)time(NULL)); seeded = 1; }
    return (uint64_t)(((unsigned __int128)rand() * (unsigned __int128)p) >> 15) % p;
}

uint64_t gf_random_nonzero(uint64_t p)
{
    uint64_t r;
    do { r = gf_random_mod(p); } while (r == 0);
    return r;
}

void gf_random_poly_coeffs(uint64_t* coeffs, int count, uint64_t p)
{
    for (int i = 0; i < count; i++)
        coeffs[i] = gf_random_mod(p);
}

uint64_t gf_crt(uint64_t a1, uint64_t m1, uint64_t a2, uint64_t m2)
{
    int64_t x, y;
    gf_gcd_extended(m1, m2, &x, &y);
    uint64_t M = m1 * m2;
    uint64_t y_mod = (y < 0) ? (uint64_t)(((int64_t)M + (y % (int64_t)M)) % (int64_t)M) : (uint64_t)y;
    uint64_t x_mod = (x < 0) ? (uint64_t)(((int64_t)M + (x % (int64_t)M)) % (int64_t)M) : (uint64_t)x;
    unsigned __int128 t1 = ((unsigned __int128)(a1 % M) * (unsigned __int128)(m2 % M)) % M;
    t1 = (t1 * (unsigned __int128)y_mod) % M;
    unsigned __int128 t2 = ((unsigned __int128)(a2 % M) * (unsigned __int128)(m1 % M)) % M;
    t2 = (t2 * (unsigned __int128)x_mod) % M;
    return (uint64_t)((t1 + t2) % M);
}

uint64_t gf_crt_multi(const uint64_t* a, const uint64_t* m, int count)
{
    if (count < 1 || !a || !m) return 0;
    if (count == 1) return a[0] % m[0];
    uint64_t result = a[0] % m[0];
    uint64_t M = m[0];
    for (int i = 1; i < count; i++) {
        result = gf_crt(result, M, a[i] % m[i], m[i]);
        M *= m[i];
    }
    return result;
}

void gf_batch_add(uint64_t* out, const uint64_t* a,
                  const uint64_t* b, int count, uint64_t p)
{
    for (int i = 0; i < count; i++) out[i] = gf_add(a[i], b[i], p);
}

void gf_batch_mul(uint64_t* out, const uint64_t* a,
                  const uint64_t* b, int count, uint64_t p)
{
    for (int i = 0; i < count; i++) out[i] = gf_mul(a[i], b[i], p);
}

void gf_batch_pow(uint64_t* out, const uint64_t* bases,
                  const uint64_t* exps, int count, uint64_t p)
{
    for (int i = 0; i < count; i++) out[i] = gf_pow(bases[i], exps[i], p);
}

void gf_to_hex(uint64_t a, char* buf, int buflen)
{
    if (!buf || buflen < 1) return;
    if (a == 0) {
        buf[0] = '0';
        if (buflen > 1) buf[1] = '\0';
        return;
    }
    int pos = 0;
    char temp[17];
    int tpos = 0;
    while (a > 0) {
        uint64_t digit = a & 0xF;
        temp[tpos++] = (digit < 10) ? (char)('0' + digit)
                                     : (char)('a' + digit - 10);
        a >>= 4;
    }
    while (tpos > 0 && pos < buflen - 1)
        buf[pos++] = temp[--tpos];
    buf[pos] = '\0';
}

int gf_from_hex(const char* hex, uint64_t* out)
{
    if (!hex || !out) return VSS_ERR_NULL_POINTER;
    *out = 0;
    while (*hex) {
        char c = *hex;
        uint64_t digit;
        if (c >= '0' && c <= '9') digit = (uint64_t)(c - '0');
        else if (c >= 'a' && c <= 'f') digit = (uint64_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') digit = (uint64_t)(c - 'A' + 10);
        else return VSS_ERR_INVALID_PARAM;
        *out = (*out << 4) | digit;
        hex++;
    }
    return VSS_OK;
}
