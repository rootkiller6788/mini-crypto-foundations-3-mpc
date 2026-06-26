/**
 * @file mpc_core.c
 * @brief Core MPC type implementations - field arithmetic, instance management,
 *        feasibility checking, and round lower bounds.
 *
 * Each function implements an independent knowledge point:
 *   L1: MPC instance lifecycle (init, corrupt, verify, print)
 *   L2: Information-theoretic feasibility with (n,t,broadcast)
 *   L2: Guaranteed output delivery vs fairness impossibility
 *   L2: Majority type classification across BGW/CCD thresholds
 *   L2: Achievable output type determination
 *   L2: Round complexity lower bound (Gennaro et al. 2002)
 *   L3: GF(p) modular arithmetic on 256-bit operands: add, sub, mul, inv, pow
 *   L3: Field element comparison, zero-test, random generation, prime setup
 *
 * References:
 *   Ben-Or, Goldwasser, Wigderson (1988) [BGW]
 *   Chaum, Crepeau, Damgard (1988) [CCD]
 *   Cleve (1986) fairness impossibility for t >= n/2
 *   Gennaro, Ishai, Kushilevitz, Rabin (2002) round bounds
 */

#include "mpc_core.h"
#include <string.h>
#include <stdio.h>

#define LIMBS 4

/* ---------- 256-bit limb helpers (L3: Mathematical Structures) ---------- */

static void limbs_zero(uint64_t *a) {
    for (int i = 0; i < LIMBS; i++) a[i] = 0;
}

static bool limbs_is_zero(const uint64_t *a) {
    for (int i = 0; i < LIMBS; i++)
        if (a[i] != 0) return false;
    return true;
}

static int limbs_cmp(const uint64_t *a, const uint64_t *b) {
    for (int i = LIMBS - 1; i >= 0; i--) {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return 1;
    }
    return 0;
}

static void limbs_copy(uint64_t *dst, const uint64_t *src) {
    for (int i = 0; i < LIMBS; i++) dst[i] = src[i];
}

/* out = a + b, returns carry out beyond LIMBS limbs.
 * Safe when out aliases a or b (copies inputs first). */
static int limbs_add(uint64_t *out, const uint64_t *a, const uint64_t *b) {
    uint64_t acopy[LIMBS], bcopy[LIMBS];
    limbs_copy(acopy, a);
    limbs_copy(bcopy, b);
    uint64_t carry = 0;
    for (int i = 0; i < LIMBS; i++) {
        uint64_t s = acopy[i] + bcopy[i] + carry;
        carry = (s < acopy[i] || (carry && s == acopy[i])) ? 1 : 0;
        out[i] = s;
    }
    return (int)carry;
}

/* out = a - b, returns 1 if borrow (a < b).
 * Safe when out aliases a or b (copies inputs first). */
static int limbs_sub(uint64_t *out, const uint64_t *a, const uint64_t *b) {
    uint64_t acopy[LIMBS], bcopy[LIMBS];
    limbs_copy(acopy, a);
    limbs_copy(bcopy, b);
    uint64_t borrow = 0;
    for (int i = 0; i < LIMBS; i++) {
        uint64_t sub = bcopy[i] + borrow;
        out[i] = acopy[i] - sub;
        borrow = (acopy[i] < sub) ? 1 : 0;
    }
    return (int)borrow;
}

/* Schoolbook multiplication: (a * b) -> 2*LIMBS limbs out.
 * Complexity: O(LIMBS^2) 64-bit multiplications.
 * Knowledge point: multi-precision integer multiplication, the cost
 * bottleneck in modular field ops. */
static void limbs_mul_full(uint64_t *out, const uint64_t *a, const uint64_t *b) {
    for (int i = 0; i < 2 * LIMBS; i++) out[i] = 0;
    for (int i = 0; i < LIMBS; i++) {
        uint64_t carry = 0;
        for (int j = 0; j < LIMBS; j++) {
            /* Decompose into 32-bit halves for portable 128-bit multiply */
            uint64_t al = a[i] & 0xFFFFFFFFULL, ah = a[i] >> 32;
            uint64_t bl = b[j] & 0xFFFFFFFFULL, bh = b[j] >> 32;
            uint64_t lo_ll = al * bl;
            uint64_t lo_lh = al * bh;
            uint64_t lo_hl = ah * bl;
            uint64_t lo_hh = ah * bh;

            uint64_t mid = (lo_ll >> 32) + (lo_lh & 0xFFFFFFFFULL) + (lo_hl & 0xFFFFFFFFULL);
            uint64_t hi = lo_hh + (lo_lh >> 32) + (lo_hl >> 32) + (mid >> 32);
            uint64_t lo = (lo_ll & 0xFFFFFFFFULL) | ((mid & 0xFFFFFFFFULL) << 32);

            uint64_t s = out[i + j] + lo + carry;
            carry = hi + (s < out[i + j] ? 1 : (s < lo ? 1 : 0));
            out[i + j] = s;
        }
        out[i + LIMBS] += carry;
    }
}

/* Shift-and-subtract modular reduction: a (2*LIMBS limbs) mod p.
 * Reduces a number up to 512 bits modulo a 256-bit prime.
 * This is correct but O(bit-length diff) — acceptable for 256-bit.
 * Knowledge point: modular reduction, the core building block for
 * performing field arithmetic in GF(p) used throughout MPC. */
/* Find bit-length of a multi-limb number (1-based, 0 if number is 0) */
static int limbs_bitlen(const uint64_t *v, int nlimbs) {
    for (int i = nlimbs - 1; i >= 0; i--) {
        if (v[i]) {
            for (int b = 63; b >= 0; b--)
                if (v[i] & ((uint64_t)1 << b)) return i * 64 + b + 1;
        }
    }
    return 0;
}

/* Get bit b (0-indexed) from a multi-limb number */
static int limbs_getbit(const uint64_t *v, int b) {
    int li = b / 64;
    int bi = b % 64;
    return (int)((v[li] >> bi) & 1ULL);
}

/* Set bit b (0-indexed) in a multi-limb number */
static void limbs_mod_reduce(uint64_t *a, const uint64_t *p) {
    /* Binary long division: a = q*p + r, return r.
     * Since a < p^2 (product of two field elements), q is at most
     * bitlen(a) - bitlen(p) + 1 bits, and this division terminates
     * in at most bitlen(a) - bitlen(p) + 1 steps.
     *
     * Algorithm: restores divisor (non-restoring inspired).
     * We build the remainder bit by bit from most significant down. */
    uint64_t r[2 * LIMBS];
    for (int i = 0; i < 2 * LIMBS; i++) r[i] = 0;

    int msb_p = limbs_bitlen(p, LIMBS);
    if (msb_p == 0) { for (int i = 0; i < LIMBS; i++) a[i] = 0; return; }

    /* Process bits of a from most significant to least significant */
    for (int bi = 2 * LIMBS * 64 - 1; bi >= 0; bi--) {
        /* Shift r left by 1, bring in next bit of a */
        uint64_t carry = limbs_getbit(a, bi);
        for (int i = 0; i < 2 * LIMBS; i++) {
            uint64_t next_carry = r[i] >> 63;
            r[i] = (r[i] << 1) | carry;
            carry = next_carry;
        }
        /* If r >= p, subtract p and set quotient bit */
        if (limbs_bitlen(r, 2 * LIMBS) >= msb_p) {
            /* Check if r >= p by comparing the top LIMBS limbs */
            /* Actually, just try subtracting and check borrow */
            int cmp = 0;
            for (int j = 2 * LIMBS - 1; j >= 0 && cmp == 0; j--) {
                uint64_t pj = (j < LIMBS) ? p[j] : 0;
                if (r[j] > pj) cmp = 1;
                else if (r[j] < pj) cmp = -1;
            }
            if (cmp >= 0) {
                /* r -= p */
                uint64_t borrow = 0;
                for (int j = 0; j < 2 * LIMBS; j++) {
                    uint64_t sub = (j < LIMBS ? p[j] : 0) + borrow;
                    if (r[j] < sub) {
                        r[j] = r[j] - sub;
                        borrow = 1;
                    } else {
                        r[j] = r[j] - sub;
                        borrow = 0;
                    }
                }
            }
        }
    }
    for (int i = 0; i < LIMBS; i++) a[i] = r[i];
}

/* ==================== Field Arithmetic API (L3) ==================== */

void mpcf_from_uint64(mpc_field_element_t *out, uint64_t value,
                       const mpc_field_element_t *prime) {
    limbs_zero(out->limbs);
    out->limbs[0] = value;
    if (value > 0 && limbs_cmp(out->limbs, prime->limbs) >= 0) {
        uint64_t buf[2 * LIMBS];
        for (int i = 0; i < LIMBS; i++) buf[i] = out->limbs[i];
        for (int i = LIMBS; i < 2 * LIMBS; i++) buf[i] = 0;
        limbs_mod_reduce(buf, prime->limbs);
        for (int i = 0; i < LIMBS; i++) out->limbs[i] = buf[i];
    }
}

void mpcf_add(mpc_field_element_t *out,
               const mpc_field_element_t *a,
               const mpc_field_element_t *b,
               const mpc_field_element_t *p) {
    uint64_t tmp[2 * LIMBS];
    memset(tmp, 0, sizeof(tmp));
    int carry = limbs_add(tmp, a->limbs, b->limbs);
    if (carry) tmp[LIMBS] = 1;
    if (carry || limbs_cmp(tmp, p->limbs) >= 0)
        limbs_sub(tmp, tmp, p->limbs);
    for (int i = 0; i < LIMBS; i++) out->limbs[i] = tmp[i];
}

void mpcf_sub(mpc_field_element_t *out,
               const mpc_field_element_t *a,
               const mpc_field_element_t *b,
               const mpc_field_element_t *p) {
    int borrow = limbs_sub(out->limbs, a->limbs, b->limbs);
    if (borrow) limbs_add(out->limbs, out->limbs, p->limbs);
}

void mpcf_mul(mpc_field_element_t *out,
               const mpc_field_element_t *a,
               const mpc_field_element_t *b,
               const mpc_field_element_t *p) {
    uint64_t prod[2 * LIMBS];
    limbs_mul_full(prod, a->limbs, b->limbs);
    limbs_mod_reduce(prod, p->limbs);
    for (int i = 0; i < LIMBS; i++) out->limbs[i] = prod[i];
}

/* Right-shift a multi-limb number by 1 bit (division by 2) */
static void limbs_shr1(uint64_t *v, int nlimbs) {
    uint64_t carry = 0;
    for (int i = nlimbs - 1; i >= 0; i--) {
        uint64_t new_carry = v[i] & 1;
        v[i] = (v[i] >> 1) | (carry << 63);
        carry = new_carry;
    }
}

/* Check if a multi-limb number is even (LSB is 0) */
static bool limbs_is_even(const uint64_t *v) {
    return (v[0] & 1) == 0;
}

/* Extended binary GCD (Stein's algorithm) for modular inverse.
 * Computes a^{-1} mod p using only shifts, comparisons, and subtractions.
 * No division required — O(bit-length) iterations, each O(limbs). */
static bool limbs_binary_inv(uint64_t *out,
                              const uint64_t *a, const uint64_t *p) {
    /* Algorithm: Binary extended Euclidean
     * Computes x such that a*x ≡ 1 (mod p), assuming gcd(a,p)=1.
     *
     * Initialize: u = p, v = a, A = 0, B = 1, C = 1, D = 0
     * Invariant: u = A*p + B*a (reduced), v = C*p + D*a
     *
     * After removing common factors of 2:
     *   While u != 0 and v != 0:
     *     If u even: u /= 2, A /= 2, B /= 2 (adjusting mod p if odd)
     *     If v even: v /= 2, C /= 2, D /= 2
     *     If u >= v: u = (u - v) / 2, A -= C, B -= D (then /2)
     *     Else:       v = (v - u) / 2, C -= A, D -= B (then /2)
     *
     * At end: if u == 0, C*a ≡ D ≡ gcd(a,p) (mod p)... actually
     * we need the Bezout coefficient of a.
     *
     * Simpler approach for prime modulus:
     * We compute gcd(a,p) = 1 = sa + tp.
     * Then s = a^{-1} mod p.
     *
     * Binary extended GCD with Bezout tracking:
     * Let u = a, v = p, B = 1, D = 0
     * Maintain: a*B + p*? = u,  a*D + p*? = v
     *
     * While u != 0 and v != 0:
     *   Remove factors of 2 from u, adjusting B accordingly
     *   Remove factors of 2 from v, adjusting D accordingly
     *   If u >= v: u -= v, B -= D
     *   Else: v -= u, D -= B
     *
     * When v == 0: gcd = u, B = a^{-1} mod p (adjusted)
     */

    uint64_t u[LIMBS], v[LIMBS], B[LIMBS], D[LIMBS];
    limbs_copy(u, a);
    limbs_copy(v, p);
    limbs_zero(B); B[0] = 1;
    limbs_zero(D); /* D[0] = 0 */

    while (!limbs_is_zero(u) && !limbs_is_zero(v)) {
        /* Remove factors of 2 from u */
        while (!limbs_is_zero(u) && limbs_is_even(u)) {
            limbs_shr1(u, LIMBS);
            if (limbs_is_even(B)) {
                limbs_shr1(B, LIMBS);
            } else {
                /* B = (B + p) / 2 */
                limbs_add(B, B, p);
                limbs_shr1(B, LIMBS);
            }
        }

        /* Remove factors of 2 from v */
        while (!limbs_is_zero(v) && limbs_is_even(v)) {
            limbs_shr1(v, LIMBS);
            if (limbs_is_even(D)) {
                limbs_shr1(D, LIMBS);
            } else {
                limbs_add(D, D, p);
                limbs_shr1(D, LIMBS);
            }
        }

        /* Both u and v are now odd */
        if (limbs_is_zero(u) || limbs_is_zero(v)) break;

        if (limbs_cmp(u, v) >= 0) {
            /* u = (u - v) / 2 */
            limbs_sub(u, u, v);
            limbs_shr1(u, LIMBS);
            /* B = (B - D) / 2 mod p */
            if (limbs_sub(B, B, D))
                limbs_add(B, B, p);
            if (limbs_is_even(B)) {
                limbs_shr1(B, LIMBS);
            } else {
                limbs_add(B, B, p);
                limbs_shr1(B, LIMBS);
            }
        } else {
            /* v = (v - u) / 2 */
            limbs_sub(v, v, u);
            limbs_shr1(v, LIMBS);
            /* D = (D - B) / 2 mod p */
            if (limbs_sub(D, D, B))
                limbs_add(D, D, p);
            if (limbs_is_even(D)) {
                limbs_shr1(D, LIMBS);
            } else {
                limbs_add(D, D, p);
                limbs_shr1(D, LIMBS);
            }
        }
    }

    /* If u == 0, gcd(a,p) = v, inverse is D mod p (since v*D ≡ a mod p?) */
    /* Actually, when v becomes 0 or u becomes 0, we need to extract the result */
    if (limbs_is_zero(u)) {
        /* v should be 1 if gcd=1 */
        limbs_copy(out, D);
    } else {
        /* u should be 1, B is the inverse */
        limbs_copy(out, B);
    }
    return true;
}

bool mpcf_inv(mpc_field_element_t *out,
               const mpc_field_element_t *a,
               const mpc_field_element_t *p) {
    /* Compute a^{-1} mod p using the binary extended Euclidean algorithm.
     * Complexity: O(bits * limbs) — no division, only shifts and subtractions.
     *
     * Theorem: For prime p, every nonzero a in GF(p) has a unique inverse. */
    if (mpcf_is_zero(a)) return false;
    return limbs_binary_inv(out->limbs, a->limbs, p->limbs);
}

void mpcf_pow(mpc_field_element_t *out,
               const mpc_field_element_t *a,
               uint64_t e,
               const mpc_field_element_t *p) {
    /* Binary exponentiation (square-and-multiply). O(log e) field mults.
     * Used in threshold signatures and ElGamal threshold decryption
     * where we need g^sk or c1^{sk_i} computations in GF(p). */
    mpc_field_element_t base, result;
    mpcf_copy(&base, a);
    limbs_zero(result.limbs);
    result.limbs[0] = 1;

    while (e) {
        if (e & 1) mpcf_mul(&result, &result, &base, p);
        mpcf_mul(&base, &base, &base, p);
        e >>= 1;
    }
    mpcf_copy(out, &result);
}

bool mpcf_eq(const mpc_field_element_t *a, const mpc_field_element_t *b) {
    for (int i = 0; i < LIMBS; i++)
        if (a->limbs[i] != b->limbs[i]) return false;
    return true;
}

bool mpcf_is_zero(const mpc_field_element_t *a) {
    return limbs_is_zero(a->limbs);
}

void mpcf_copy(mpc_field_element_t *dst, const mpc_field_element_t *src) {
    limbs_copy(dst->limbs, src->limbs);
}

void mpcf_random(mpc_field_element_t *out,
                  const mpc_field_element_t *prime,
                  uint64_t seed) {
    /* Deterministic pseudo-random field element for testing.
     * Each party in MPC needs independent randomness for:
     * - Secret sharing polynomials (Shamir)
     * - OT sender randomness in GMW
     * - Nonce generation in threshold signatures
     * Real systems use CSPRNG (e.g., HMAC-DRBG). */
    uint64_t state = seed;
    for (int i = 0; i < LIMBS; i++) {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        out->limbs[i] = state ^ (state >> 31);
    }
    uint64_t buf[2 * LIMBS];
    for (int i = 0; i < LIMBS; i++) buf[i] = out->limbs[i];
    for (int i = LIMBS; i < 2 * LIMBS; i++) buf[i] = 0;
    limbs_mod_reduce(buf, prime->limbs);
    for (int i = 0; i < LIMBS; i++) out->limbs[i] = buf[i];
}

void mpcf_set_standard_prime(mpc_field_element_t *prime) {
    /* secp256k1 prime: p = 2^256 - 2^32 - 977 */
    limbs_zero(prime->limbs);
    prime->limbs[0] = 0xFFFFFFFEFFFFFC2FULL;
    prime->limbs[1] = 0xFFFFFFFFFFFFFFFFULL;
    prime->limbs[2] = 0xFFFFFFFFFFFFFFFFULL;
    prime->limbs[3] = 0xFFFFFFFFFFFFFFFFULL;
}

void mpcf_set_small_prime(mpc_field_element_t *prime, uint64_t p) {
    limbs_zero(prime->limbs);
    prime->limbs[0] = p;
}

/* ==================== MPC Instance Lifecycle (L1) ==================== */

bool mpc_instance_init(mpc_instance_t *inst, uint32_t n, uint32_t t,
                        mpc_security_model_t security,
                        mpc_corruption_model_t corruption,
                        mpc_synchrony_model_t synchrony,
                        bool has_broadcast) {
    if (n < 2 || n > MPC_MAX_PARTIES) return false;
    if (t >= n) return false;
    memset(inst, 0, sizeof(mpc_instance_t));
    inst->num_parties = n;
    inst->threshold = t;
    inst->security = security;
    inst->corruption = corruption;
    inst->synchrony = synchrony;
    inst->round = 0;
    inst->majority_type = mpc_classify_majority(n, t, has_broadcast);
    inst->output_type = mpc_achievable_output(n, t);
    mpcf_set_standard_prime(&inst->field_prime);
    for (uint32_t i = 0; i < n; i++) {
        inst->parties[i].party_id = i;
        inst->parties[i].is_corrupted = false;
        inst->parties[i].is_active = true;
        for (int j = 0; j < 32; j++)
            inst->parties[i].private_key[j] = (uint8_t)((i * 97 + j * 31) & 0xFF);
    }
    return true;
}

bool mpc_corrupt_party(mpc_instance_t *inst, uint32_t party_id) {
    if (party_id >= inst->num_parties) return false;
    inst->parties[party_id].is_corrupted = true;
    return true;
}

uint32_t mpc_corrupted_count(const mpc_instance_t *inst) {
    uint32_t c = 0;
    for (uint32_t i = 0; i < inst->num_parties; i++)
        if (inst->parties[i].is_corrupted) c++;
    return c;
}

bool mpc_verify_threshold(const mpc_instance_t *inst) {
    return mpc_corrupted_count(inst) <= inst->threshold;
}

void mpc_instance_print(const mpc_instance_t *inst) {
    printf("=== MPC Instance ===\n");
    printf("Parties: %u  Threshold(t): %u  Round: %u\n",
           inst->num_parties, inst->threshold, inst->round);
    printf("Security: %s\n",
           inst->security == MPC_SECURITY_SEMI_HONEST ? "Semi-Honest" :
           inst->security == MPC_SECURITY_MALICIOUS   ? "Malicious" : "Covert");
    printf("Majority: %s\n",
           inst->majority_type == MPC_MAJORITY_HONEST_STRICT ? "Honest Strict" :
           inst->majority_type == MPC_MAJORITY_HONEST_CRYPTOGRAPHIC ? "Honest Crypto" :
           "Dishonest");
    printf("Output: %s  Corrupted: %u/%u\n",
           inst->output_type == MPC_OUTPUT_GUARANTEED_DELIVERY ? "Guaranteed" :
           inst->output_type == MPC_OUTPUT_FAIR ? "Fair" :
           inst->output_type == MPC_OUTPUT_UNFAIR ? "Unfair" : "Identifiable Abort",
           mpc_corrupted_count(inst), inst->num_parties);
}

/* ==================== L2: Core Feasibility Functions ==================== */

bool mpc_info_theoretic_feasible(uint32_t n, uint32_t t, bool has_broadcast) {
    /* Theorem (BGW 1988, CCD 1988):
     * IT security with guaranteed delivery:
     *   With broadcast:     iff t < n/2
     *   Without broadcast:  iff t < n/3
     * These bounds are tight by Cleve (1986) and CCD lower bounds. */
    if (n == 0) return false;
    return has_broadcast ? (2 * t < n) : (3 * t < n);
}

bool mpc_guaranteed_delivery_possible(uint32_t n, uint32_t t) {
    /* Cleve 1986: t >= n/2 => guaranteed delivery impossible in plain model. */
    return (n > 0) && (2 * t < n);
}

mpc_majority_type_t mpc_classify_majority(uint32_t n, uint32_t t,
                                           bool has_broadcast) {
    /* Central taxonomy of the submodule:
     * t < n/3, no bcast: IT honest strict  (CCD)
     * t < n/2, bcast:    IT honest strict  (BGW)
     * t < n/2 w/o bcast: Computational honest
     * t >= n/2:          Dishonest majority (GMW/Yao) */
    if (has_broadcast && 2 * t < n) return MPC_MAJORITY_HONEST_STRICT;
    if (!has_broadcast && 3 * t < n) return MPC_MAJORITY_HONEST_STRICT;
    if (2 * t < n) return MPC_MAJORITY_HONEST_CRYPTOGRAPHIC;
    return MPC_MAJORITY_DISHONEST;
}

mpc_output_type_t mpc_achievable_output(uint32_t n, uint32_t t) {
    /* Output guarantees in decreasing strength:
     * t < n/3: Guaranteed Delivery
     * t < n/2: Fair (all-or-nothing)
     * t >= n/2: Unfair (security with abort) */
    if (3 * t < n) return MPC_OUTPUT_GUARANTEED_DELIVERY;
    if (2 * t < n) return MPC_OUTPUT_FAIR;
    return MPC_OUTPUT_UNFAIR;
}

uint32_t mpc_round_lower_bound(uint32_t n, uint32_t t, bool single_output) {
    /* Gennaro-Ishai-Kushilevitz-Rabin (2002):
     * Dishonest majority (t >= n/2) needs 2 rounds unless single receiver.
     * Honest majority can be constant-round (1 round in our model). */
    if (single_output) return 1;
    return (2 * t >= n) ? 2 : 1;
}
