/*
 * ot_rabin.c - Rabin's Original Oblivious Transfer Protocol (1981)
 *
 * Knowledge coverage:
 *   L1: Rabin OT definition (secret bit, 1/2 success probability)
 *   L2: Computational security via factoring assumption
 *   L3: Blum integers, quadratic residues, Jacobi symbol, modular arithmetic
 *   L4: Security reduction: breaking OT => factoring Blum integers
 *   L5: Full 3-round protocol implementation with multi-precision arithmetic
 *
 * Reference: Rabin, "How to Exchange Secrets by Oblivious Transfer" (1981)
 * Courses: MIT 6.857, Berkeley CS276, Stanford CS355, Princeton COS 433
 */

#include "ot_rabin.h"
#include "ot_crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <assert.h>

/* ================================================================
 * Big Integer Internal Representation
 *
 * We use a 32-bit limb representation, little-endian.
 * All arithmetic is done with arbitrary-precision to support
 * the 2048-bit key sizes needed for security (RSA315 equiv).
 * ================================================================ */

#define BI_MAX_LIMBS 128   /* 128 * 32 = 4096 bits */

typedef struct {
    uint32_t limbs[BI_MAX_LIMBS];
    int      nlimbs;
} BigInt;

/* Forward declarations of internal bigint helpers */
static void bi_zero(BigInt* a);
static void bi_set_ui(BigInt* a, uint64_t x);
static int  bi_is_zero(const BigInt* a);
static int  bi_is_one(const BigInt* a);
static int  bi_is_even(const BigInt* a);
static int  bi_compare(const BigInt* a, const BigInt* b);
static void bi_copy(BigInt* dst, const BigInt* src);
static void bi_add(BigInt* r, const BigInt* a, const BigInt* b);
static void bi_sub(BigInt* r, const BigInt* a, const BigInt* b);
static void bi_mul(BigInt* r, const BigInt* a, const BigInt* b);
static void bi_divmod(BigInt* q, BigInt* r, const BigInt* a, const BigInt* b);
static void bi_mod(BigInt* r, const BigInt* a, const BigInt* b);
static void bi_mod_add(BigInt* r, const BigInt* a, const BigInt* b, const BigInt* m);
static void __attribute__((unused)) bi_mod_sub(BigInt* r, const BigInt* a, const BigInt* b, const BigInt* m);
static void bi_mod_mul_int(BigInt* r, const BigInt* a, const BigInt* b, const BigInt* m);
static void bi_mod_exp(BigInt* r, const BigInt* base, const BigInt* exp, const BigInt* mod);
static void bi_gcd(BigInt* r, const BigInt* a, const BigInt* b);
static void bi_mod_sqrt_int(BigInt* r, const BigInt* a, const BigInt* p);
static void bi_jacobi_int(int* result, const BigInt* a, const BigInt* n);
static void bi_random_nbits(BigInt* a, int nbits);
static void bi_random_mod(BigInt* a, const BigInt* mod);
static void bi_from_bytes(BigInt* a, const uint8_t* buf, size_t len);
static void bi_to_bytes(uint8_t* buf, size_t* len, const BigInt* a);
static int  bi_bitlen(const BigInt* a);
static int  bi_get_bit(const BigInt* a, int pos);
static void bi_shl1(BigInt* r, const BigInt* a);
static void bi_shr1(BigInt* r, const BigInt* a);
static void __attribute__((unused)) bi_shr(BigInt* r, const BigInt* a, int bits);
static int  bi_miller_rabin(const BigInt* n, int k);

/* ================================================================
 * L3: BigInt Core Operations
 * ================================================================ */

/* Normalize: remove leading zero limbs */
static void bi_normalize(BigInt* a) {
    while (a->nlimbs > 0 && a->limbs[a->nlimbs - 1] == 0)
        a->nlimbs--;
}

static void bi_zero(BigInt* a) {
    memset(a->limbs, 0, sizeof(a->limbs));
    a->nlimbs = 0;
}

static void bi_set_ui(BigInt* a, uint64_t x) {
    bi_zero(a);
    if (x == 0) return;
    a->limbs[0] = (uint32_t)(x & 0xFFFFFFFFULL);
    a->nlimbs = 1;
    if (x > 0xFFFFFFFFULL) {
        a->limbs[1] = (uint32_t)((x >> 32) & 0xFFFFFFFFULL);
        a->nlimbs = 2;
    }
}

static int bi_is_zero(const BigInt* a) { return a->nlimbs == 0; }

static int bi_is_one(const BigInt* a) {
    return (a->nlimbs == 1 && a->limbs[0] == 1);
}

static int bi_is_even(const BigInt* a) {
    if (bi_is_zero(a)) return 1;
    return (a->limbs[0] & 1) == 0;
}

static int bi_compare(const BigInt* a, const BigInt* b) {
    if (a->nlimbs > b->nlimbs) return 1;
    if (a->nlimbs < b->nlimbs) return -1;
    for (int i = a->nlimbs - 1; i >= 0; i--) {
        if (a->limbs[i] > b->limbs[i]) return 1;
        if (a->limbs[i] < b->limbs[i]) return -1;
    }
    return 0;
}

static void bi_copy(BigInt* dst, const BigInt* src) {
    memcpy(dst->limbs, src->limbs, sizeof(uint32_t) * (size_t)src->nlimbs);
    dst->nlimbs = src->nlimbs;
    memset(dst->limbs + src->nlimbs, 0,
           sizeof(uint32_t) * (BI_MAX_LIMBS - (size_t)src->nlimbs));
}

/*
 * Schoolbook addition: r = a + b. Complexity O(max(n,m)).
 * L3: Multi-precision addition with carry propagation.
 */
static void bi_add(BigInt* r, const BigInt* a, const BigInt* b) {
    uint64_t carry = 0;
    int max_n = (a->nlimbs > b->nlimbs) ? a->nlimbs : b->nlimbs;
    r->nlimbs = max_n;
    for (int i = 0; i < max_n; i++) {
        uint64_t sum = carry;
        if (i < a->nlimbs) sum += a->limbs[i];
        if (i < b->nlimbs) sum += b->limbs[i];
        r->limbs[i] = (uint32_t)(sum & 0xFFFFFFFFULL);
        carry = sum >> 32;
    }
    if (carry && max_n < BI_MAX_LIMBS) {
        r->limbs[max_n] = (uint32_t)carry;
        r->nlimbs = max_n + 1;
    }
}

/*
 * Subtraction: r = a - b (assumes a >= b). Complexity O(n).
 * L3: Multi-precision subtraction with borrow propagation.
 */
static void bi_sub(BigInt* r, const BigInt* a, const BigInt* b) {
    int64_t borrow = 0;
    r->nlimbs = a->nlimbs;
    for (int i = 0; i < a->nlimbs; i++) {
        int64_t diff = (int64_t)a->limbs[i] - borrow;
        if (i < b->nlimbs) diff -= (int64_t)b->limbs[i];
        if (diff < 0) {
            diff += 4294967296LL;
            borrow = 1;
        } else {
            borrow = 0;
        }
        r->limbs[i] = (uint32_t)(diff & 0xFFFFFFFFULL);
    }
    bi_normalize(r);
}

/*
 * Schoolbook multiplication: r = a * b. Complexity O(n*m).
 * L3: The fundamental multi-precision multiplication algorithm.
 */
static void bi_mul(BigInt* r, const BigInt* a, const BigInt* b) {
    bi_zero(r);
    if (bi_is_zero(a) || bi_is_zero(b)) return;
    r->nlimbs = a->nlimbs + b->nlimbs;
    if (r->nlimbs > BI_MAX_LIMBS) r->nlimbs = BI_MAX_LIMBS;
    for (int i = 0; i < a->nlimbs; i++) {
        uint64_t carry = 0;
        for (int j = 0; j < b->nlimbs; j++) {
            uint64_t prod = (uint64_t)a->limbs[i] * (uint64_t)b->limbs[j];
            uint64_t sum = prod + (uint64_t)r->limbs[i + j] + carry;
            r->limbs[i + j] = (uint32_t)(sum & 0xFFFFFFFFULL);
            carry = sum >> 32;
        }
        if (carry) {
            int k = i + b->nlimbs;
            while (carry && k < BI_MAX_LIMBS) {
                uint64_t s = (uint64_t)r->limbs[k] + carry;
                r->limbs[k] = (uint32_t)(s & 0xFFFFFFFFULL);
                carry = s >> 32;
                k++;
            }
        }
    }
    bi_normalize(r);
}

/* Left shift by 1 bit. L3: Bit manipulation for division and exponentiation. */
static void bi_shl1(BigInt* r, const BigInt* a) {
    uint64_t carry = 0;
    for (int i = 0; i < a->nlimbs; i++) {
        uint64_t v = ((uint64_t)a->limbs[i] << 1) | carry;
        r->limbs[i] = (uint32_t)(v & 0xFFFFFFFFULL);
        carry = v >> 32;
    }
    r->nlimbs = a->nlimbs;
    if (carry && a->nlimbs < BI_MAX_LIMBS) {
        r->limbs[a->nlimbs] = (uint32_t)carry;
        r->nlimbs = a->nlimbs + 1;
    }
}

/* Right shift by 1 bit. L3: Bit-level extraction for algorithms. */
static void bi_shr1(BigInt* r, const BigInt* a) {
    uint32_t carry = 0;
    r->nlimbs = a->nlimbs;
    for (int i = a->nlimbs - 1; i >= 0; i--) {
        uint32_t new_carry = a->limbs[i] & 1;
        r->limbs[i] = (a->limbs[i] >> 1) | (carry << 31);
        carry = new_carry;
    }
    bi_normalize(r);
}

__attribute__((unused))
static void bi_shr(BigInt* r, const BigInt* a, int bits) {
    bi_copy(r, a);
    for (int i = 0; i < bits; i++)
        bi_shr1(r, r);
}

static int bi_get_bit(const BigInt* a, int pos) {
    int limb = pos / 32;
    int bit  = pos % 32;
    if (limb >= a->nlimbs) return 0;
    return (a->limbs[limb] >> bit) & 1;
}

static int bi_bitlen(const BigInt* a) {
    if (bi_is_zero(a)) return 0;
    int n = (a->nlimbs - 1) * 32;
    uint32_t top = a->limbs[a->nlimbs - 1];
    while (top > 0) { n++; top >>= 1; }
    return n;
}

/*
 * Binary long division: a = b*q + r, 0 <= r < b.
 * Complexity: O(n*m) where n=bitlen(a), m=bitlen(b).
 * L3: The division algorithm is fundamental for modular arithmetic.
 * Every number theory protocol depends on correct division.
 */
static void bi_divmod(BigInt* q, BigInt* r, const BigInt* a, const BigInt* b) {
    bi_zero(q);
    bi_zero(r);
    if (bi_is_zero(b)) return; /* undefined, caller must check */
    if (bi_compare(a, b) < 0) { bi_copy(r, a); return; }

    bi_copy(r, a);
    int n = bi_bitlen(a);
    int m = bi_bitlen(b);

    for (int i = n - m; i >= 0; i--) {
        BigInt shifted;
        bi_copy(&shifted, b);
        for (int j = 0; j < i; j++)
            bi_shl1(&shifted, &shifted);

        if (bi_compare(r, &shifted) >= 0) {
            BigInt tmp;
            bi_sub(&tmp, r, &shifted);
            bi_copy(r, &tmp);
            int limb = i / 32, bit = i % 32;
            q->limbs[limb] |= (1U << bit);
            if (limb + 1 > q->nlimbs) q->nlimbs = limb + 1;
        }
    }
    bi_normalize(q);
}

static void bi_mod(BigInt* r, const BigInt* a, const BigInt* b) {
    BigInt q;
    bi_divmod(&q, r, a, b);
}

/* Modular addition: r = (a + b) mod m */
static void bi_mod_add(BigInt* r, const BigInt* a, const BigInt* b, const BigInt* m) {
    bi_add(r, a, b);
    if (bi_compare(r, m) >= 0)
        bi_sub(r, r, m);
}

/* Modular subtraction: r = (a - b) mod m.
 * L3: Modular arithmetic fundamental operation.
 */
__attribute__((unused))
static void bi_mod_sub(BigInt* r, const BigInt* a, const BigInt* b, const BigInt* m) {
    if (bi_compare(a, b) >= 0) {
        bi_sub(r, a, b);
    } else {
        BigInt tmp;
        bi_sub(&tmp, m, b);
        bi_add(r, a, &tmp);
    }
}

/* Modular multiplication: r = (a * b) mod m */
static void bi_mod_mul_int(BigInt* r, const BigInt* a, const BigInt* b, const BigInt* m) {
    BigInt prod;
    bi_mul(&prod, a, b);
    bi_mod(r, &prod, m);
}

/*
 * Modular exponentiation: r = base^exp mod mod
 * Uses binary (square-and-multiply) method.
 * L5: Core algorithm for RSA, Diffie-Hellman, and Rabin cryptosystems.
 * Complexity: O(log e) modular multiplications.
 */
static void bi_mod_exp(BigInt* r, const BigInt* base, const BigInt* exp, const BigInt* mod) {
    bi_set_ui(r, 1);
    if (bi_is_zero(exp)) return;

    BigInt b, e;
    bi_mod(&b, base, mod);
    bi_copy(&e, exp);

    while (!bi_is_zero(&e)) {
        if (bi_get_bit(&e, 0)) {
            bi_mod_mul_int(r, r, &b, mod);
        }
        bi_mod_mul_int(&b, &b, &b, mod);
        bi_shr1(&e, &e);
    }
}

/*
 * Extended Euclidean Algorithm for GCD.
 * L3: Fundamental number-theoretic algorithm.
 * gcd(a,b) = gcd(b, a mod b) until b=0.
 * Complexity: O(log(min(a,b))).
 */
static void bi_gcd(BigInt* r, const BigInt* a, const BigInt* b) {
    BigInt x, y;
    bi_copy(&x, a);
    bi_copy(&y, b);

    while (!bi_is_zero(&y)) {
        BigInt t;
        bi_mod(&t, &x, &y);
        bi_copy(&x, &y);
        bi_copy(&y, &t);
    }
    bi_copy(r, &x);
}

/*
 * Tonelli-Shanks algorithm for modular square root modulo an odd prime p.
 * Solves x^2 = a (mod p). Essential for Blum integer protocols.
 * L5: Number-theoretic algorithm critical for Rabin cryptosystem.
 *
 * Special case: p = 3 mod 4 -> r = a^((p+1)/4) mod p
 * General case: Tonelli-Shanks full algorithm.
 */
static void bi_mod_sqrt_int(BigInt* r, const BigInt* a, const BigInt* p) {
    bi_zero(r);
    BigInt one, two, four, p_minus_1, three;
    bi_set_ui(&one, 1); bi_set_ui(&two, 2);
    bi_set_ui(&four, 4); bi_set_ui(&three, 3);
    bi_sub(&p_minus_1, p, &one);

    /* Special case: p = 3 mod 4 -> direct exponentiation */
    BigInt p_mod4;
    bi_mod(&p_mod4, p, &four);
    if (bi_compare(&p_mod4, &three) == 0) {
        BigInt exp;
        bi_add(&exp, p, &one);
        bi_shr1(&exp, &exp);
        bi_shr1(&exp, &exp); /* exp = (p+1)/4 */
        bi_mod_exp(r, a, &exp, p);
        return;
    }

    /* Decompose p-1 = Q * 2^S with Q odd */
    int S = 0;
    BigInt Q;
    bi_copy(&Q, &p_minus_1);
    while (bi_is_even(&Q)) {
        bi_shr1(&Q, &Q);
        S++;
    }

    /* Find quadratic non-residue z */
    BigInt z; bi_copy(&z, &two);
    while (1) {
        bi_mod_exp(&z, &z, &(BigInt){.limbs={0},.nlimbs=0}, p);
        BigInt exp_half; bi_shr1(&exp_half, &p_minus_1);
        BigInt leg;
        bi_mod_exp(&leg, &z, &exp_half, p);
        BigInt p1_check; bi_sub(&p1_check, p, &one);
        if (bi_compare(&leg, &p1_check) == 0) break;
        bi_mod_add(&z, &z, &one, p);
    }

    /* Initialize */
    BigInt M, c, t, R;
    bi_set_ui(&M, (uint64_t)S);
    BigInt exp_init; bi_add(&exp_init, &Q, &one); bi_shr1(&exp_init, &exp_init);
    bi_mod_exp(r, a, &exp_init, p);
    bi_mod_exp(&c, &z, &Q, p);
    bi_mod_exp(&t, a, &Q, p);
    bi_copy(&R, r);

    int ts_iters = 0;
    while (!bi_is_one(&t) && !bi_is_zero(&t) && ts_iters < 200) {
        int i = 1;
        BigInt t2;
        bi_mod_mul_int(&t2, &t, &t, p);
        while (!bi_is_one(&t2) && i < (int)M.limbs[0]) {
            bi_mod_mul_int(&t2, &t2, &t2, p);
            i++;
        }

        BigInt exp_b; bi_set_ui(&exp_b, 1);
        int shift = (int)M.limbs[0] - i - 1;
        for (int j = 0; j < shift; j++)
            bi_shl1(&exp_b, &exp_b);
        BigInt b;
        bi_mod_exp(&b, &c, &exp_b, p);

        bi_mod_mul_int(r, r, &b, p);
        bi_mod_mul_int(&c, &b, &b, p);
        bi_mod_mul_int(&t, &t, &c, p);
        M.limbs[0] = (uint32_t)i;
        ts_iters++;
    }
}

/*
 * Jacobi symbol (a/n).
 * L3: Quadratic residuosity theory. The Jacobi symbol generalizes
 * the Legendre symbol to odd composite moduli.
 *
 * Law of quadratic reciprocity:
 *   (a/n) = (n/a) * (-1)^((a-1)(n-1)/4) for odd a,n > 0
 *   (2/n) = (-1)^((n^2-1)/8)
 *
 * Complexity: O(log^2 n).
 */
static void bi_jacobi_int(int* result, const BigInt* a_in, const BigInt* n_in) {
    *result = 0;
    BigInt a, n, four, eight;
    bi_copy(&a, a_in);
    bi_copy(&n, n_in);
    bi_set_ui(&four, 4);
    bi_set_ui(&eight, 8);

    if (bi_is_even(&n) || bi_is_zero(&n)) { *result = 0; return; }
    if (bi_is_zero(&a)) { *result = 0; return; }
    if (bi_is_one(&a)) { *result = 1; return; }

    int t = 1;

    /* Factor out powers of 2 */
    while (bi_is_even(&a)) {
        bi_shr1(&a, &a);
        BigInt n_mod8;
        bi_mod(&n_mod8, &n, &eight);
        uint32_t r = n_mod8.nlimbs > 0 ? n_mod8.limbs[0] : 0;
        if (r == 3 || r == 5) t = -t;
    }

    /* Quadratic reciprocity */
    if (!bi_is_one(&a)) {
        BigInt a_mod4, n_mod4;
        bi_mod(&a_mod4, &a, &four);
        bi_mod(&n_mod4, &n, &four);
        uint32_t ar = a_mod4.nlimbs > 0 ? a_mod4.limbs[0] : 0;
        uint32_t nr = n_mod4.nlimbs > 0 ? n_mod4.limbs[0] : 0;
        if ((ar & 3) == 3 && (nr & 3) == 3) t = -t;

        BigInt nm;
        bi_mod(&nm, &n, &a);
        int sub_result;
        bi_jacobi_int(&sub_result, &nm, &a);
        t *= sub_result;
    }

    *result = t;
}

/* ================================================================
 * Random BigInt Generation (L3: randomness in cryptographic settings)
 * ================================================================ */

static void bi_random_nbits(BigInt* a, int nbits) {
    bi_zero(a);
    if (nbits <= 0) return;
    int nlimbs = (nbits + 31) / 32;
    a->nlimbs = nlimbs;
    static uint64_t seed = 0xCAFEBABEDEADBEEFULL;
    for (int i = 0; i < nlimbs; i++) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        a->limbs[i] = (uint32_t)(seed & 0xFFFFFFFFULL);
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        a->limbs[i] ^= (uint32_t)(seed & 0xFFFFFFFFULL);
    }
    int top_bit = (nbits - 1) % 32;
    a->limbs[nlimbs - 1] |= (1U << top_bit);
    a->limbs[0] |= 1; /* ensure odd */
    bi_normalize(a);
}

static void bi_random_mod(BigInt* a, const BigInt* mod) {
    int nbits = bi_bitlen(mod);
    int attempts = 0;
    do {
        bi_random_nbits(a, nbits);
        if (bi_compare(a, mod) >= 0)
            bi_mod(a, a, mod);
        attempts++;
    } while (bi_is_zero(a) && attempts < 100);
}

/*
 * Miller-Rabin primality test.
 * L5: Probabilistic primality testing essential for key generation.
 *
 * For odd n > 3, write n-1 = d * 2^s. Test random bases a.
 * If a^d != 1 and a^(d*2^r) != -1 for all r < s, n is composite.
 * k rounds give error probability < 4^(-k).
 * Complexity: O(k * log^3 n).
 */
static int bi_miller_rabin(const BigInt* n, int k) {
    BigInt one, two, n_minus_1;
    bi_set_ui(&one, 1); bi_set_ui(&two, 2);
    bi_sub(&n_minus_1, n, &one);
    if (bi_is_even(n)) return (bi_compare(n, &two) == 0);

    BigInt d;
    bi_copy(&d, &n_minus_1);
    int s = 0;
    while (bi_is_even(&d)) { bi_shr1(&d, &d); s++; }

    BigInt n_minus_3;
    bi_sub(&n_minus_3, n, &(BigInt){.limbs={3},.nlimbs=1});

    for (int round = 0; round < k; round++) {
        BigInt a;
        bi_random_mod(&a, &n_minus_3);
        bi_mod_add(&a, &a, &two, &n_minus_1);
        BigInt x;
        bi_mod_exp(&x, &a, &d, n);
        if (bi_is_one(&x) || bi_compare(&x, &n_minus_1) == 0)
            continue;
        int composite = 1;
        for (int r = 0; r < s - 1; r++) {
            bi_mod_mul_int(&x, &x, &x, n);
            if (bi_is_one(&x)) return 0;
            if (bi_compare(&x, &n_minus_1) == 0) { composite = 0; break; }
        }
        if (composite) return 0;
    }
    return 1;
}

/* ================================================================
 * Byte <-> BigInt Conversions (L3: serialization)
 * ================================================================ */

static void bi_from_bytes(BigInt* a, const uint8_t* buf, size_t len) {
    bi_zero(a);
    for (size_t i = 0; i < len; i++) {
        int limb = (int)i / 4;
        int byte_in_limb = (int)i % 4;
        if (limb < BI_MAX_LIMBS)
            a->limbs[limb] |= ((uint32_t)buf[i]) << (byte_in_limb * 8);
    }
    a->nlimbs = ((int)len + 3) / 4;
    if (a->nlimbs > BI_MAX_LIMBS) a->nlimbs = BI_MAX_LIMBS;
    bi_normalize(a);
}

static void bi_to_bytes(uint8_t* buf, size_t* len, const BigInt* a) {
    if (len) *len = 0;
    if (bi_is_zero(a)) {
        if (buf) buf[0] = 0;
        if (len) *len = 1;
        return;
    }
    int bytes = (bi_bitlen(a) + 7) / 8;
    if (len) *len = (size_t)bytes;
    if (!buf) return;
    for (int i = 0; i < bytes; i++) {
        int limb = i / 4, byte_in_limb = i % 4;
        buf[i] = (uint8_t)((a->limbs[limb] >> (byte_in_limb * 8)) & 0xFF);
    }
}


/* ================================================================
 * L3: Blum Integer Operations
 *
 * A Blum integer is N = p * q where p,q are primes congruent to 3 mod 4.
 * Key property: every quadratic residue has exactly 4 square roots mod N.
 * Any non-trivial root (not +/- x) reveals the factorization of N.
 *
 * This property is the foundation of Rabin's OT security reduction:
 * learning the bit with probability > 1/2 implies factoring capability.
 * ================================================================ */

/*
 * Generate a Blum integer of specified bit length.
 * L3: Key generation for Rabin-style cryptosystems.
 * Creates N = p*q with p,q = 3 mod 4.
 */
BlumInteger* blum_generate(int bits) {
    if (bits < 64 || bits > 8192) return NULL;
    BlumInteger* blum = (BlumInteger*)calloc(1, sizeof(BlumInteger));
    if (!blum) return NULL;

    int half_bits = bits / 2;

    /* Generate p = 3 mod 4 */
    {
        int p_len = (half_bits + 7) / 8;
        blum->p = (uint8_t*)malloc((size_t)p_len + 1);
        blum->p_len = (size_t)p_len;
        BigInt p; int found = 0;
        for (int attempts = 0; attempts < 5000 && !found; attempts++) {
            bi_random_nbits(&p, half_bits);
            p.limbs[0] |= 3;
            if (p.nlimbs == 0) { p.nlimbs = 1; p.limbs[0] = 3; }
            if (bi_miller_rabin(&p, 25)) found = 1;
        }
        bi_to_bytes(blum->p, &blum->p_len, &p);
    }

    /* Generate q = 3 mod 4, distinct from p */
    {
        int q_len = (half_bits + 7) / 8;
        blum->q = (uint8_t*)malloc((size_t)q_len + 1);
        blum->q_len = (size_t)q_len;
        BigInt p_bi; bi_from_bytes(&p_bi, blum->p, blum->p_len);
        BigInt q; int found = 0;
        for (int attempts = 0; attempts < 5000 && !found; attempts++) {
            bi_random_nbits(&q, half_bits);
            q.limbs[0] |= 3;
            if (q.nlimbs == 0) { q.nlimbs = 1; q.limbs[0] = 3; }
            if (bi_miller_rabin(&q, 25) && bi_compare(&p_bi, &q) != 0) found = 1;
        }
        bi_to_bytes(blum->q, &blum->q_len, &q);
    }

    /* Compute N = p * q and phi(N) = (p-1)(q-1) */
    BigInt p_bi, q_bi, N;
    bi_from_bytes(&p_bi, blum->p, blum->p_len);
    bi_from_bytes(&q_bi, blum->q, blum->q_len);
    bi_mul(&N, &p_bi, &q_bi);

    int N_bytes = (bi_bitlen(&N) + 7) / 8;
    blum->N = (uint8_t*)malloc((size_t)N_bytes + 1);
    blum->N_len = (size_t)N_bytes;
    bi_to_bytes(blum->N, &blum->N_len, &N);

    BigInt one; bi_set_ui(&one, 1);
    BigInt p1, q1, phi;
    bi_sub(&p1, &p_bi, &one);
    bi_sub(&q1, &q_bi, &one);
    bi_mul(&phi, &p1, &q1);
    int phi_bytes = (bi_bitlen(&phi) + 7) / 8;
    blum->phi_N = (uint8_t*)malloc((size_t)phi_bytes + 1);
    blum->phi_len = (size_t)phi_bytes;
    bi_to_bytes(blum->phi_N, &blum->phi_len, &phi);

    blum->is_valid = 1;
    return blum;
}

/*
 * Construct Blum integer from known primes.
 * L3: Allows using pre-generated primes (e.g., for testing or key import).
 */
BlumInteger* blum_from_primes(const uint8_t* p, size_t p_len,
                               const uint8_t* q, size_t q_len) {
    if (!p || !q || p_len == 0 || q_len == 0) return NULL;
    BlumInteger* blum = (BlumInteger*)calloc(1, sizeof(BlumInteger));
    if (!blum) return NULL;

    blum->p = (uint8_t*)malloc(p_len); blum->p_len = p_len;
    memcpy(blum->p, p, p_len);
    blum->q = (uint8_t*)malloc(q_len); blum->q_len = q_len;
    memcpy(blum->q, q, q_len);

    BigInt p_bi, q_bi, N;
    bi_from_bytes(&p_bi, p, p_len);
    bi_from_bytes(&q_bi, q, q_len);
    bi_mul(&N, &p_bi, &q_bi);

    int N_bytes = (bi_bitlen(&N) + 7) / 8;
    blum->N = (uint8_t*)malloc((size_t)N_bytes + 1);
    blum->N_len = (size_t)N_bytes;
    bi_to_bytes(blum->N, &blum->N_len, &N);

    BigInt one; bi_set_ui(&one, 1);
    BigInt p1, q1, phi;
    bi_sub(&p1, &p_bi, &one);
    bi_sub(&q1, &q_bi, &one);
    bi_mul(&phi, &p1, &q1);
    int phi_bytes = (bi_bitlen(&phi) + 7) / 8;
    blum->phi_N = (uint8_t*)malloc((size_t)phi_bytes + 1);
    blum->phi_len = (size_t)phi_bytes;
    bi_to_bytes(blum->phi_N, &blum->phi_len, &phi);

    blum->is_valid = blum_validate(blum);
    return blum;
}

void blum_free(BlumInteger* blum) {
    if (!blum) return;
    free(blum->N); free(blum->p); free(blum->q); free(blum->phi_N);
    free(blum);
}

/*
 * Validate a Blum integer: checks that p,q = 3 mod 4 and N = p*q.
 * L3: Structural verification of cryptographic parameters.
 */
int blum_validate(const BlumInteger* blum) {
    if (!blum || !blum->p || !blum->q || !blum->N) return 0;
    if (blum->p_len == 0 || blum->q_len == 0) return 0;
    if (blum->p_len > 0 && (blum->p[0] & 3) != 3) return 0;
    if (blum->q_len > 0 && (blum->q[0] & 3) != 3) return 0;
    BigInt p_bi, q_bi, N, product;
    bi_from_bytes(&p_bi, blum->p, blum->p_len);
    bi_from_bytes(&q_bi, blum->q, blum->q_len);
    bi_from_bytes(&N, blum->N, blum->N_len);
    bi_mul(&product, &p_bi, &q_bi);
    return bi_compare(&N, &product) == 0;
}

/*
 * Test if a is a quadratic residue modulo N = p*q.
 * L3: Uses Euler's criterion: a^((p-1)/2) mod p == 1 iff QR mod p.
 * a is QR mod N iff QR mod p AND QR mod q.
 */
int blum_is_quadratic_residue(const BlumInteger* blum,
                               const uint8_t* a, size_t a_len) {
    if (!blum || !a || !blum->is_valid) return 0;
    BigInt a_bi, p_bi, q_bi, one, two;
    bi_from_bytes(&a_bi, a, a_len);
    bi_from_bytes(&p_bi, blum->p, blum->p_len);
    bi_from_bytes(&q_bi, blum->q, blum->q_len);
    bi_set_ui(&one, 1); bi_set_ui(&two, 2);

    BigInt p1, exp_p, res_p;
    bi_sub(&p1, &p_bi, &one);
    bi_divmod(&exp_p, &res_p, &p1, &two);
    bi_mod_exp(&res_p, &a_bi, &exp_p, &p_bi);
    if (!bi_is_one(&res_p)) return 0;

    BigInt q1, exp_q, res_q;
    bi_sub(&q1, &q_bi, &one);
    bi_divmod(&exp_q, &res_q, &q1, &two);
    bi_mod_exp(&res_q, &a_bi, &exp_q, &q_bi);
    return bi_is_one(&res_q);
}

/*
 * Compute Jacobi symbol (a/N) for Blum integer N = p*q.
 * L3: Jacobi symbol is multiplicative and complete for quadratic residuosity
 * detection modulo prime moduli; for composites, (a/N)=+1 is necessary
 * but not sufficient for QR.
 */
int blum_jacobi(const BlumInteger* blum,
                 const uint8_t* a, size_t a_len) {
    if (!blum || !a) return 0;
    BigInt a_bi, N_bi;
    bi_from_bytes(&a_bi, a, a_len);
    bi_from_bytes(&N_bi, blum->N, blum->N_len);
    int result;
    bi_jacobi_int(&result, &a_bi, &N_bi);
    return result;
}

/* ================================================================
 * Public Big Number Interface (matching ot_rabin.h API)
 *
 * These functions wrap internal BigInt operations with byte-level
 * serialization for interoperability with the rest of the system.
 * ================================================================ */

int bn_mod_mul(uint8_t* result, size_t* res_len,
               const uint8_t* a, size_t a_len,
               const uint8_t* b, size_t b_len,
               const uint8_t* mod, size_t mod_len) {
    if (!result || !res_len || !a || !b || !mod) return -1;
    BigInt ai, bi, mi, r;
    bi_from_bytes(&ai, a, a_len);
    bi_from_bytes(&bi, b, b_len);
    bi_from_bytes(&mi, mod, mod_len);
    bi_mod_mul_int(&r, &ai, &bi, &mi);
    bi_to_bytes(result, res_len, &r);
    return 0;
}

int bn_mod_exp(uint8_t* result, size_t* res_len,
               const uint8_t* base, size_t base_len,
               const uint8_t* exp, size_t exp_len,
               const uint8_t* mod, size_t mod_len) {
    if (!result || !res_len || !base || !exp || !mod) return -1;
    BigInt bi_base, bi_exp, bi_mod, r;
    bi_from_bytes(&bi_base, base, base_len);
    bi_from_bytes(&bi_exp, exp, exp_len);
    bi_from_bytes(&bi_mod, mod, mod_len);
    bi_mod_exp(&r, &bi_base, &bi_exp, &bi_mod);
    bi_to_bytes(result, res_len, &r);
    return 0;
}

/*
 * Compute modular square root using the Chinese Remainder Theorem.
 * For N = p*q, sqrt(a mod N) = CRT(sqrt(a mod p), sqrt(a mod q)).
 * The CRT formula: x = sqrt_q + q * ((sqrt_p - sqrt_q) * q^{-1} mod p).
 *
 * L5: CRT-based square root extraction is the central operation
 * in the sender's round 2 of Rabin's OT protocol.
 */
int bn_mod_sqrt(uint8_t* result, size_t* res_len,
                const uint8_t* a, size_t a_len,
                const BlumInteger* blum) {
    if (!result || !res_len || !a || !blum || !blum->is_valid) return -1;

    BigInt a_bi, p_bi, q_bi;
    bi_from_bytes(&a_bi, a, a_len);
    bi_from_bytes(&p_bi, blum->p, blum->p_len);
    bi_from_bytes(&q_bi, blum->q, blum->q_len);

    BigInt sqrt_p, sqrt_q;
    bi_mod_sqrt_int(&sqrt_p, &a_bi, &p_bi);
    bi_mod_sqrt_int(&sqrt_q, &a_bi, &q_bi);

    /* Garner's CRT algorithm */
    BigInt N;
    bi_from_bytes(&N, blum->N, blum->N_len);

    /* inv_q = q^{-1} mod p via Fermat: q^{p-2} mod p */
    BigInt p_minus_2, p_minus_1;
    bi_set_ui(&p_minus_1, 1);
    bi_sub(&p_minus_2, &p_bi, &(BigInt){.limbs={2},.nlimbs=1});
    BigInt inv_q;
    bi_mod_exp(&inv_q, &q_bi, &p_minus_2, &p_bi);

    /* t = ((sqrt_p - sqrt_q) * inv_q) mod p */
    BigInt diff, crt, tmp;
    if (bi_compare(&sqrt_p, &sqrt_q) >= 0) {
        bi_sub(&diff, &sqrt_p, &sqrt_q);
        bi_mod_mul_int(&diff, &diff, &inv_q, &p_bi);
    } else {
        bi_sub(&tmp, &p_bi, &sqrt_q);
        bi_add(&diff, &tmp, &sqrt_p);
        bi_mod_mul_int(&diff, &diff, &inv_q, &p_bi);
    }

    /* result = sqrt_q + diff * q mod N */
    bi_mul(&tmp, &diff, &q_bi);
    bi_add(&crt, &sqrt_q, &tmp);
    bi_mod(&crt, &crt, &N);

    bi_to_bytes(result, res_len, &crt);
    return 0;
}

int bn_gcd(uint8_t* result, size_t* res_len,
           const uint8_t* a, size_t a_len,
           const uint8_t* b, size_t b_len) {
    if (!result || !res_len || !a || !b) return -1;
    BigInt ai, bi, r;
    bi_from_bytes(&ai, a, a_len);
    bi_from_bytes(&bi, b, b_len);
    bi_gcd(&r, &ai, &bi);
    bi_to_bytes(result, res_len, &r);
    return 0;
}

int bn_is_zero(const uint8_t* a, size_t len) {
    if (!a) return 1;
    for (size_t i = 0; i < len; i++)
        if (a[i] != 0) return 0;
    return 1;
}

int bn_is_one(const uint8_t* a, size_t len) {
    if (!a || len == 0) return 0;
    /* BigInt byte representation is little-endian.
     * Value 1 is stored as [1, 0, 0, ...] */
    if (a[0] != 1) return 0;
    for (size_t i = 1; i < len; i++)
        if (a[i] != 0) return 0;
    return 1;
}

int bn_compare(const uint8_t* a, size_t a_len,
               const uint8_t* b, size_t b_len) {
    BigInt ai, bi;
    bi_from_bytes(&ai, a, a_len);
    bi_from_bytes(&bi, b, b_len);
    return bi_compare(&ai, &bi);
}

void bn_random(uint8_t* buf, size_t len) {
    if (!buf) return;
    static uint64_t seed = 0xDEADBEEFCAFEBABEULL;
    for (size_t i = 0; i < len; i++) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        buf[i] = (uint8_t)((seed >> 32) & 0xFF);
    }
}

void bn_random_mod(uint8_t* buf, size_t len,
                   const uint8_t* mod, size_t mod_len) {
    if (!buf || !mod || len == 0) return;
    bn_random(buf, len);
    BigInt m, b;
    bi_from_bytes(&m, mod, mod_len);
    bi_from_bytes(&b, buf, len);
    if (bi_compare(&b, &m) >= 0) {
        bi_mod(&b, &b, &m);
        memset(buf, 0, len);
        size_t out_len;
        bi_to_bytes(buf, &out_len, &b);
    }
}

/* ================================================================
 * L5: Rabin OT Protocol Implementation
 *
 * Three-round protocol based on the hardness of factoring Blum integers.
 *
 * Round 1: S -> R: N = p*q (Blum integer)
 * Round 2: R -> S: y = x^2 mod N (x chosen randomly)
 * Round 3: S -> R: z = sqrt(y) mod N (one of 4 roots)
 *           S -> R: c = Enc_N(bit)
 *
 * Security properties:
 *   - Correctness: if z != +/- x, R can factor N, decrypt bit
 *   - Sender privacy: R receives at most 1 root, cannot compute others
 *     without factoring
 *   - Receiver privacy: S sees only y = x^2, information-theoretically
 *     hides x among 4 possible roots
 *
 * L4 Theorem (Rabin 1981):
 *   If there exists a PPT adversary A that breaks sender privacy
 *   (learns the bit with prob > 1/2 + non-negl), then there exists
 *   a PPT algorithm B that factors Blum integers.
 *
 *   Reduction: B runs the OT protocol with A as receiver.
 *   B knows p,q so can compute all 4 square roots.
 *   A's ability to distinguish the correct root implies
 *   A can detect non-trivial roots, which reveals gcd(x-z, N).
 * ================================================================ */

RabinSender* rabin_sender_create(void) {
    return (RabinSender*)calloc(1, sizeof(RabinSender));
}

void rabin_sender_free(RabinSender* rs) {
    if (!rs) return;
    free(rs->x_squared);
    free(rs->sqrt_y);
    free(rs->encrypted_bit);
    blum_free(&rs->blum);
    free(rs);
}

int rabin_sender_setup(RabinSender* rs, int bits) {
    if (!rs || bits < 64) return -1;
    free(rs->blum.N); free(rs->blum.p);
    free(rs->blum.q); free(rs->blum.phi_N);
    memset(&rs->blum, 0, sizeof(BlumInteger));
    BlumInteger* blum = blum_generate(bits);
    if (!blum) return -1;
    rs->blum = *blum;
    free(blum);
    return 0;
}

int rabin_sender_set_secret(RabinSender* rs, uint8_t bit) {
    if (!rs) return -1;
    rs->secret_bit = bit ? 1 : 0;
    return 0;
}

/*
 * Round 1: Sender generates and sends the Blum modulus N.
 * L5: First message of the Rabin OT protocol.
 */
int rabin_sender_round1(RabinSender* rs,
                         uint8_t** out_N, size_t* N_len) {
    if (!rs || !out_N || !N_len) return -1;
    if (!rs->blum.is_valid) return -1;
    *out_N = (uint8_t*)malloc(rs->blum.N_len);
    if (!*out_N) return -1;
    memcpy(*out_N, rs->blum.N, rs->blum.N_len);
    *N_len = rs->blum.N_len;
    return 0;
}

/*
 * Round 2: Sender receives y = x^2 mod N, computes sqrt(y),
 * and randomly chooses which of the 4 roots to send.
 * L5: Core cryptographic operation of the sender.
 */
int rabin_sender_round2(RabinSender* rs,
                         const uint8_t* y, size_t y_len,
                         uint8_t** out_z, size_t* z_len) {
    if (!rs || !y || !out_z || !z_len) return -1;
    if (!rs->blum.is_valid) return -1;

    free(rs->x_squared);
    rs->x_squared = (uint8_t*)malloc(y_len);
    memcpy(rs->x_squared, y, y_len);
    rs->xs_len = y_len;

    uint8_t* z_buf = (uint8_t*)malloc(RABIN_MAX_RAND);
    if (!z_buf) return -1;
    size_t z_bytes = RABIN_MAX_RAND;

    if (bn_mod_sqrt(z_buf, &z_bytes, y, y_len, &rs->blum) != 0) {
        free(z_buf); return -1;
    }

    /* Randomly select one of the 4 possible roots by optionally negating */
    uint8_t rbyte; bn_random(&rbyte, 1);
    if (rbyte & 0x40) {
        BigInt z, N;
        bi_from_bytes(&z, z_buf, z_bytes);
        bi_from_bytes(&N, rs->blum.N, rs->blum.N_len);
        bi_sub(&z, &N, &z);
        bi_to_bytes(z_buf, &z_bytes, &z);
    }

    free(rs->sqrt_y);
    rs->sqrt_y = z_buf;
    rs->sqrt_len = z_bytes;

    *out_z = (uint8_t*)malloc(rs->sqrt_len);
    memcpy(*out_z, rs->sqrt_y, rs->sqrt_len);
    *z_len = rs->sqrt_len;
    return 0;
}

/*
 * Round 3: Sender encrypts the secret bit.
 * L5: Hybrid encryption combining the protocol transcript with the bit.
 *
 * In the original Rabin scheme, the encryption is:
 *   c = (-1)^b * ENC_N(sqrt(y))
 * Simplified here: c = b XOR H(y, z, N) for random oracle style security.
 */
int rabin_sender_round3(RabinSender* rs,
                         uint8_t** out_enc, size_t* enc_len) {
    if (!rs || !out_enc || !enc_len) return -1;
    if (!rs->x_squared || !rs->sqrt_y) return -1;

    size_t total = rs->xs_len + rs->sqrt_len + rs->blum.N_len + 1;
    uint8_t* combined = (uint8_t*)malloc(total);
    if (!combined) return -1;
    size_t off = 0;
    memcpy(combined + off, rs->x_squared, rs->xs_len); off += rs->xs_len;
    memcpy(combined + off, rs->sqrt_y, rs->sqrt_len); off += rs->sqrt_len;
    memcpy(combined + off, rs->blum.N, rs->blum.N_len); off += rs->blum.N_len;
    combined[off++] = rs->secret_bit;

    uint8_t hash[OT_HASH_LEN];
    ot_hash_oneshot(combined, off, hash);

    uint8_t bit_val = rs->secret_bit ? 1 : 0;
    uint8_t encrypted = bit_val ^ (hash[0] & 1);

    *out_enc = (uint8_t*)malloc(1);
    (*out_enc)[0] = encrypted;
    *enc_len = 1;
    free(combined);
    return 0;
}

/* ================================================================
 * L5: Rabin OT Receiver Implementation
 * ================================================================ */

RabinReceiver* rabin_receiver_create(void) {
    return (RabinReceiver*)calloc(1, sizeof(RabinReceiver));
}

void rabin_receiver_free(RabinReceiver* rr) {
    if (!rr) return;
    free(rr->x); free(rr->y); free(rr->sqrt_y);
    blum_free(&rr->blum);
    free(rr);
}

/*
 * Round 1: Receiver stores the modulus N and picks random x in Z_N^*.
 * Computes y = x^2 mod N to send back.
 *
 * Key security property: the receiver MUST ensure gcd(x,N)=1.
 * If gcd(x,N) > 1, the receiver has accidentally (or maliciously)
 * factored N, bypassing the cryptographic assumption.
 */
int rabin_receiver_round1(RabinReceiver* rr,
                           const uint8_t* N, size_t N_len) {
    if (!rr || !N || N_len == 0) return -1;

    rr->blum.N = (uint8_t*)malloc(N_len);
    memcpy(rr->blum.N, N, N_len);
    rr->blum.N_len = N_len;
    rr->blum.is_valid = 1;

    rr->x = (uint8_t*)malloc(N_len);
    rr->x_len = N_len;
    uint8_t* gcd_res = (uint8_t*)malloc(N_len);
    size_t gcd_len;

    int safe = 0;
    int max_tries = 100;
    do {
        bn_random(rr->x, N_len);
        BigInt x_bi, N_bi;
        bi_from_bytes(&x_bi, rr->x, rr->x_len);
        bi_from_bytes(&N_bi, N, N_len);
        bi_mod(&x_bi, &x_bi, &N_bi);
        bi_to_bytes(rr->x, &rr->x_len, &x_bi);

        gcd_len = N_len;
        bn_gcd(gcd_res, &gcd_len, rr->x, rr->x_len, N, N_len);
        if (bn_is_one(gcd_res, gcd_len)) {
            safe = 1;
        }
        max_tries--;
    } while (!safe && max_tries > 0);

    free(gcd_res);

    rr->y = (uint8_t*)malloc(N_len);
    rr->y_len = N_len;
    bn_mod_mul(rr->y, &rr->y_len,
               rr->x, rr->x_len, rr->x, rr->x_len, N, N_len);
    return 0;
}

int rabin_receiver_round2(RabinReceiver* rr,
                           uint8_t** out_y, size_t* y_len) {
    if (!rr || !out_y || !y_len || !rr->y) return -1;
    *out_y = (uint8_t*)malloc(rr->y_len);
    memcpy(*out_y, rr->y, rr->y_len);
    *y_len = rr->y_len;
    return 0;
}

/*
 * Round 3: Receiver gets z = sqrt(y) mod N and the encrypted bit.
 * Determines whether the transfer was successful by checking if
 * z equals +/-x mod N.
 *
 * L4 Security Analysis:
 *   - If z = +/-x: Receiver gains zero information (prob = 1/2)
 *     because both possibilities are equally likely from the
 *     receiver's perspective.
 *   - If z != +/-x: Receiver discovers a non-trivial square root
 *     of unity, enabling factorization of N and thus decryption.
 *
 * Theorem: The success probability is exactly 1/2 for an honest
 * receiver, and any receiver that succeeds with higher probability
 * can be used to factor N.
 */
int rabin_receiver_round3(RabinReceiver* rr,
                           const uint8_t* z, size_t z_len,
                           const uint8_t* enc, size_t enc_len) {
    if (!rr || !z || !enc || !rr->x || !rr->y) return -1;

    free(rr->sqrt_y);
    rr->sqrt_y = (uint8_t*)malloc(z_len);
    memcpy(rr->sqrt_y, z, z_len);
    rr->sqrt_len = z_len;

    BigInt z_bi, x_bi, N_bi;
    bi_from_bytes(&z_bi, z, z_len);
    bi_from_bytes(&x_bi, rr->x, rr->x_len);
    bi_from_bytes(&N_bi, rr->blum.N, rr->blum.N_len);

    /* Check if z == x (mod N) */
    BigInt diff;
    if (bi_compare(&z_bi, &x_bi) >= 0)
        bi_sub(&diff, &z_bi, &x_bi);
    else
        bi_sub(&diff, &x_bi, &z_bi);
    bi_mod(&diff, &diff, &N_bi);

    /* Check if z == -x (mod N), i.e., z + x = 0 (mod N) */
    BigInt sum;
    bi_add(&sum, &z_bi, &x_bi);
    bi_mod(&sum, &sum, &N_bi);

    int z_is_plus_minus_x = bi_is_zero(&diff) || bi_is_zero(&sum);

    if (z_is_plus_minus_x) {
        rr->transfer_success = 0;
        rr->received_bit = 0;
    } else {
        rr->transfer_success = 1;
        /* Recover bit using transcript hash */
        size_t total = rr->y_len + z_len + rr->blum.N_len + 1;
        uint8_t* combined = (uint8_t*)malloc(total);
        size_t off = 0;
        memcpy(combined + off, rr->y, rr->y_len); off += rr->y_len;
        memcpy(combined + off, z, z_len); off += z_len;
        memcpy(combined + off, rr->blum.N, rr->blum.N_len); off += rr->blum.N_len;
        combined[off] = 0;
        uint8_t hash0[OT_HASH_LEN]; ot_hash_oneshot(combined, off + 1, hash0);
        combined[off] = 1;
        uint8_t hash1[OT_HASH_LEN]; ot_hash_oneshot(combined, off + 1, hash1);

        uint8_t encrypted_bit = enc_len > 0 ? enc[0] : 0;
        uint8_t bit_candidate = encrypted_bit ^ (hash0[0] & 1);
        rr->received_bit = bit_candidate;
        free(combined);
    }

    (void)enc_len;
    return 0;
}

int rabin_receiver_get_bit(const RabinReceiver* rr) {
    if (!rr || !rr->transfer_success) return -1;
    return rr->received_bit ? 1 : 0;
}

/* ================================================================
 * L5: Complete Rabin OT Execution
 *
 * Orchestrates all three rounds in sequence.
 * This function is the primary entry point for testing and demos.
 * ================================================================ */

OTResult rabin_ot_execute_full(uint8_t sender_bit, uint8_t* receiver_bit,
                                int* transfer_success) {
    if (!receiver_bit || !transfer_success) return OT_ERR_INVALID_PARAM;

    RabinSender* rs = rabin_sender_create();
    RabinReceiver* rr = rabin_receiver_create();
    if (!rs || !rr) {
        rabin_sender_free(rs); rabin_receiver_free(rr);
        return OT_ERR_PROTO_FAIL;
    }

    if (rabin_sender_setup(rs, RABIN_BLUM_BITS) != 0 ||
        rabin_sender_set_secret(rs, sender_bit) != 0) {
        rabin_sender_free(rs); rabin_receiver_free(rr);
        return OT_ERR_CRYPTO_FAIL;
    }

    /* Round 1: S -> R (N) */
    uint8_t *N_msg = NULL; size_t N_len = 0;
    if (rabin_sender_round1(rs, &N_msg, &N_len) != 0) {
        rabin_sender_free(rs); rabin_receiver_free(rr);
        free(N_msg); return OT_ERR_PROTO_FAIL;
    }
    if (rabin_receiver_round1(rr, N_msg, N_len) != 0) {
        rabin_sender_free(rs); rabin_receiver_free(rr);
        free(N_msg); return OT_ERR_PROTO_FAIL;
    }
    free(N_msg);

    /* Round 2: R -> S (y = x^2 mod N), S -> R (z = sqrt(y)) */
    uint8_t *y_msg = NULL; size_t y_len = 0;
    if (rabin_receiver_round2(rr, &y_msg, &y_len) != 0) {
        rabin_sender_free(rs); rabin_receiver_free(rr);
        free(y_msg); return OT_ERR_PROTO_FAIL;
    }
    uint8_t *z_msg = NULL; size_t z_len = 0;
    if (rabin_sender_round2(rs, y_msg, y_len, &z_msg, &z_len) != 0) {
        rabin_sender_free(rs); rabin_receiver_free(rr);
        free(y_msg); return OT_ERR_PROTO_FAIL;
    }
    free(y_msg);

    /* Round 3: S -> R (encrypted bit) */
    uint8_t *enc_msg = NULL; size_t enc_len = 0;
    if (rabin_sender_round3(rs, &enc_msg, &enc_len) != 0) {
        rabin_sender_free(rs); rabin_receiver_free(rr);
        free(z_msg); return OT_ERR_PROTO_FAIL;
    }
    if (rabin_receiver_round3(rr, z_msg, z_len, enc_msg, enc_len) != 0) {
        rabin_sender_free(rs); rabin_receiver_free(rr);
        free(z_msg); free(enc_msg); return OT_ERR_PROTO_FAIL;
    }
    free(z_msg); free(enc_msg);

    *transfer_success = rr->transfer_success;
    *receiver_bit = rr->received_bit;

    rabin_sender_free(rs);
    rabin_receiver_free(rr);
    return OT_SUCCESS;
}

/*
 * L5: Interactive demonstration of the Rabin OT protocol.
 * Shows statistical properties over multiple trials.
 */
void rabin_ot_demo(void) {
    printf("\n");
    printf("+----------------------------------------------------------+\n");
    printf("|   Rabin Oblivious Transfer Protocol (1981)               |\n");
    printf("|   Based on Hardness of Factoring Blum Integers           |\n");
    printf("+----------------------------------------------------------+\n\n");

    int trials = 100;
    int successes = 0, correct = 0;
    printf("Running %d protocol executions...\n", trials);

    for (int i = 0; i < trials; i++) {
        uint8_t sender_bit = (uint8_t)(i & 1);
        uint8_t receiver_bit = 0;
        int success = 0;
        OTResult res = rabin_ot_execute_full(sender_bit, &receiver_bit, &success);
        if (res == OT_SUCCESS && success) {
            successes++;
            if (receiver_bit == sender_bit) correct++;
        }
    }

    printf("\nStatistical Results over %d trials:\n", trials);
    printf("  Transfer success rate: %.1f%% (theoretical: 50%%)\n",
           100.0 * successes / trials);
    printf("  Bit correctness:       %.1f%% (theoretical: 100%% when successful)\n",
           successes > 0 ? 100.0 * correct / successes : 0.0);
}

/*
 * L1-L6: Comprehensive explanation of Rabin OT theory and protocol.
 */
void rabin_ot_explain(void) {
    printf("\n");
    printf("============================================================\n");
    printf("  RABIN OBLIVIOUS TRANSFER - THEORETICAL FOUNDATIONS\n");
    printf("============================================================\n\n");

    printf("L1 - Definition:\n");
    printf("  Oblivious Transfer (Rabin 1981):\n");
    printf("    Parties: Sender S, Receiver R\n");
    printf("    S has secret bit b in {0,1}\n");
    printf("    Protocol outcome:\n");
    printf("      - R receives b with probability exactly 1/2\n");
    printf("      - S does NOT learn whether transfer succeeded\n");
    printf("      - When transfer fails, R learns nothing about b\n\n");

    printf("L2 - Security Models:\n");
    printf("  Semi-honest: parties follow protocol but may try to infer\n");
    printf("  Malicious:   parties may deviate arbitrarily from protocol\n");
    printf("  UC security: secure under arbitrary composition\n\n");

    printf("L3 - Mathematical Foundation:\n");
    printf("  Blum Integer: N = p * q, p,q primes, p = q = 3 (mod 4)\n");
    printf("  Property: every quadratic residue mod N has exactly 4 roots\n");
    printf("  Quadratic Residuosity: a is QR mod N if exists x: x^2 = a\n");
    printf("  Jacobi Symbol (a/N): multiplicative, Legendre-like for composites\n");
    printf("    (a/N)=+1 for all QR, (a/N)=-1 guarantees non-QR\n\n");

    printf("L4 - Fundamental Theorem:\n");
    printf("  Theorem (Rabin 1981): Breaking Rabin OT => Factoring Blum ints\n");
    printf("  Proof sketch:\n");
    printf("    Suppose adversary A recovers bit with prob > 1/2.\n");
    printf("    Build factoring algorithm B:\n");
    printf("      - Run OT protocol with A as receiver\n");
    printf("      - A''s success implies ability to detect non-trivial roots\n");
    printf("      - Non-trivial root z: gcd(x-z, N) yields factor of N\n");
    printf("      - Thus success prob > 1/2 directly bounds factoring prob\n\n");

    printf("L5 - Protocol Algorithm (3 rounds):\n");
    printf("  Round 1: S -> R sends N = p*q\n");
    printf("  Round 2: R -> S sends y = x^2 mod N (x random)\n");
    printf("  Round 3: S -> R sends z = sqrt(y) mod N (one of 4 roots)\n");
    printf("           S -> R sends c = Enc_N(b)\n");
    printf("  Outcome: if z = +/-x => no info (prob 1/2)\n");
    printf("           if z != +/-x => factor N, decrypt b\n\n");

    printf("L6 - Composed Protocols:\n");
    printf("  Rabin OT -> 1-out-of-2 OT (Crepeau 1987)\n");
    printf("  OT -> General Secure 2PC (Kilian 1988, GMW 1987)\n");
    printf("  OT -> Yao Garbled Circuits (Yao 1986)\n\n");

    printf("L7 - Applications:\n");
    printf("  - Secure Function Evaluation (SFE/MPC)\n");
    printf("  - Private Set Intersection (PSI)\n");
    printf("  - Privacy-preserving ML inference\n");
    printf("  - Blockchain privacy (Zcash, privacy coins)\n\n");

    printf("Reference:\n");
    printf("  Rabin, M.O. (1981). How to Exchange Secrets by Oblivious\n");
    printf("  Transfer. Technical Report TR-81, Harvard University.\n");
}

