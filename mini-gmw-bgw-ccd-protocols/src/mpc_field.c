/*
 * mpc_field.c — Finite Field Arithmetic over GF(p)
 *
 * L3 Mathematical Structure:
 *   GF(p) = {0, 1, ..., p-1} with addition and multiplication modulo p.
 *   We use 64-bit integers with a default Mersenne prime 2^31-1.
 *
 *   Theorem (Fermat's Little Theorem):
 *     For prime p and a ∈ GF(p)*, a^{p-1} ≡ 1 (mod p).
 *     Hence a^{-1} = a^{p-2} mod p.
 *
 *   Theorem (Square-and-Multiply):
 *     Exponentiation a^e mod p can be computed in O(log e) multiplications
 *     by repeated squaring.
 *
 * Reference: Lidl & Niederreiter, "Finite Fields" §1.2
 *            Menezes, van Oorschot, Vanstone, "Handbook of Applied Crypto" §2.6
 */

#include "mpc_common.h"
#include <stdio.h>

static FieldElem g_modulus = MPC_DEFAULT_PRIME;

/* ── Modulus management ─────────────────────────────────── */

void mpc_field_set_modulus(FieldElem prime) {
    g_modulus = prime;
}

FieldElem mpc_field_get_modulus(void) {
    return g_modulus;
}

/* ── Basic field operations ─────────────────────────────── */

FieldElem mpc_field_add(FieldElem a, FieldElem b) {
    /* (a + b) mod p via two-step to avoid overflow */
    FieldElem r = a + b;
    if (r >= g_modulus) r -= g_modulus;
    return r;
}

FieldElem mpc_field_sub(FieldElem a, FieldElem b) {
    /* (a - b + p) mod p */
    if (a >= b) return a - b;
    return g_modulus - (b - a);
}

FieldElem mpc_field_mul(FieldElem a, FieldElem b) {
    /* (a * b) mod p using 128-bit intermediate to avoid overflow */
    /* Note: g_modulus fits in 31 bits, so product fits in 62 bits < 2^64 */
    __uint128_t prod = (__uint128_t)a * (__uint128_t)b;
    return (FieldElem)(prod % (__uint128_t)g_modulus);
}

FieldElem mpc_field_neg(FieldElem a) {
    if (a == 0) return 0;
    return g_modulus - a;
}

/* ── Multiplicative inverse via Fermat's Little Theorem ──── */

FieldElem mpc_field_inv(FieldElem a) {
    /* a^{-1} = a^{p-2} mod p (Fermat) */
    if (a == 0) return 0;  /* undefined, return 0 for safety */
    return mpc_field_pow(a, g_modulus - 2);
}

/* ── Modular exponentiation (square-and-multiply) ────────── */

FieldElem mpc_field_pow(FieldElem a, uint64_t exp) {
    FieldElem result = 1;
    FieldElem base   = a;
    while (exp > 0) {
        if (exp & 1) result = mpc_field_mul(result, base);
        base   = mpc_field_mul(base, base);
        exp >>= 1;
    }
    return result;
}

/* ── Equality testing ────────────────────────────────────── */

int mpc_field_eq(FieldElem a, FieldElem b) {
    return a == b;
}

int mpc_field_is_zero(FieldElem a) {
    return a == 0;
}

/* ── Pseudo-random field element generation ──────────────── */

FieldElem mpc_field_random(void) {
    /* Simple LCG for pedagogical use. In production, use cryptographically
     * secure PRNG. LCG parameters from Numerical Recipes (Lewis-Goodman-Miller). */
    static uint64_t seed = 123456789ULL;
    seed = (seed * 6364136223846793005ULL + 1442695040888963407ULL);
    return (FieldElem)(seed % g_modulus);
}
