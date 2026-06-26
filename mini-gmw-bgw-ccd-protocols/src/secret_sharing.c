/*
 * secret_sharing.c — Secret Sharing Schemes for MPC
 *
 * Implements four fundamental sharing schemes used in MPC protocols:
 *
 * L1 Definitions:
 *   1. Additive Sharing (over GF(p)): n-out-of-n threshold.
 *      Share(s,n): pick r_1,...,r_{n-1} ← GF(p), set r_n = s - Σ r_i
 *      Reconstruct: s = Σ shares mod p
 *      Used in: GMW protocol over arithmetic circuits
 *
 *   2. XOR Sharing (additive over GF(2)):
 *      Share(b,n): pick random bits r_1,...,r_{n-1}, set r_n = b ⊕ r_1 ⊕ ... ⊕ r_{n-1}
 *      Reconstruct: b = XOR of all shares
 *      Used in: GMW protocol for Boolean circuits
 *      Key property: XOR of shares is free (local computation)
 *
 *   3. Shamir Threshold Sharing (Shamir 1979):
 *      Share(s,t,n): pick random polynomial f(x) of degree ≤ t with f(0)=s.
 *      Party i receives f(i). Any t+1 shares reconstruct s via Lagrange.
 *      Perfect privacy: ≤ t shares reveal nothing about s.
 *      Perfect correctness: ≥ t+1 shares reconstruct s exactly.
 *      Used in: BGW protocol
 *
 *   4. Replicated Sharing (3-party): 2-out-of-3 threshold.
 *      Share(s): pick random r, r'. Shares: P1=(r,r'), P2=(r,s-r-r'), P3=(r',s-r-r').
 *      Any 2 parties can reconstruct; each party holds exactly 2 shares.
 *
 * L3 Mathematical Structure:
 *   Lagrange interpolation over GF(p):
 *     Given points (x_i, y_i) for i = 1,...,k, the unique degree-(k-1)
 *     polynomial L(x) passing through all points is:
 *       L(x) = Σ y_i · ℓ_i(x)  where ℓ_i(x) = Π_{j≠i} (x - x_j)/(x_i - x_j)
 *     The Lagrange coefficient λ_i = ℓ_i(0) = Π_{j≠i} (-x_j)/(x_i - x_j)
 *
 * L4 Theorem (Shamir Privacy):
 *   For any secret s and any collusion C ⊂ {1..n} with |C| ≤ t,
 *   the distribution of shares held by C is uniform over GF(p)^{|C|},
 *   independent of s.
 *
 * L4 Theorem (Shamir Correctness):
 *   For any subset R ⊂ {1..n} with |R| = t+1, Lagrange interpolation
 *   of the shares in R uniquely recovers f(0) = s.
 *
 * L5 Algorithm — Shamir Share:
 *   1. Choose random a_1,...,a_t ← GF(p)
 *   2. Define f(x) = s + a_1·x + a_2·x^2 + ... + a_t·x^t (mod p)
 *   3. For i = 1..n: share_i = f(i) mod p
 *
 * Complexity: O(n·t) for sharing, O(t²) for reconstruction
 *
 * Reference:
 *   Shamir, CACM 1979: "How to Share a Secret"
 *   Cramer, Damgård, Nielsen (2015) Ch.3
 *   Ben-Or, Goldwasser, Wigderson, STOC 1988
 *   Ito, Saito, Nishizeki (1987) — Replicated sharing
 */

#include "secret_sharing.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

/* ══════════════════════════════════════════════════════════════
 * 1. ADDITIVE SHARING (over GF(p))
 * ══════════════════════════════════════════════════════════════ */

AdditiveSharing* additive_share_create(FieldElem secret, int n_parties) {
    AdditiveSharing* as = (AdditiveSharing*)malloc(sizeof(AdditiveSharing));
    assert(as != NULL);
    as->n_parties = n_parties;
    as->secret    = secret;
    as->shares    = (FieldElem*)malloc((size_t)n_parties * sizeof(FieldElem));
    assert(as->shares != NULL);

    FieldElem sum = 0;
    int i;
    for (i = 0; i < n_parties - 1; i++) {
        as->shares[i] = mpc_field_random();
        sum = mpc_field_add(sum, as->shares[i]);
    }
    /* Last share = secret - sum mod p */
    as->shares[n_parties - 1] = mpc_field_sub(secret, sum);

    return as;
}

FieldElem additive_share_reconstruct(const AdditiveSharing* as) {
    FieldElem sum = 0;
    int i;
    for (i = 0; i < as->n_parties; i++) {
        sum = mpc_field_add(sum, as->shares[i]);
    }
    return sum;
}

void additive_share_add(AdditiveSharing* result,
                        const AdditiveSharing* a,
                        const AdditiveSharing* b) {
    /* Homomorphic addition: [a+b] = [a] + [b] (local computation) */
    assert(a->n_parties == b->n_parties);
    result->n_parties = a->n_parties;
    result->shares    = (FieldElem*)malloc((size_t)a->n_parties * sizeof(FieldElem));
    int i;
    for (i = 0; i < a->n_parties; i++) {
        result->shares[i] = mpc_field_add(a->shares[i], b->shares[i]);
    }
    result->secret = mpc_field_add(a->secret, b->secret);
}

void additive_share_sub(AdditiveSharing* result,
                        const AdditiveSharing* a,
                        const AdditiveSharing* b) {
    assert(a->n_parties == b->n_parties);
    result->n_parties = a->n_parties;
    result->shares    = (FieldElem*)malloc((size_t)a->n_parties * sizeof(FieldElem));
    int i;
    for (i = 0; i < a->n_parties; i++) {
        result->shares[i] = mpc_field_sub(a->shares[i], b->shares[i]);
    }
    result->secret = mpc_field_sub(a->secret, b->secret);
}

void additive_share_print(const AdditiveSharing* as) {
    printf("Additive Sharing (n=%d):\n", as->n_parties);
    printf("  Secret: %llu\n", (unsigned long long)as->secret);
    int i;
    for (i = 0; i < as->n_parties; i++) {
        printf("  P%d share: %llu\n", i, (unsigned long long)as->shares[i]);
    }
}

void additive_share_free(AdditiveSharing* as) {
    if (!as) return;
    free(as->shares);
    free(as);
}

/* ══════════════════════════════════════════════════════════════
 * 2. XOR SHARING (Additive over GF(2))
 * ══════════════════════════════════════════════════════════════ */

XORSharing* xor_share_create(const uint8_t* secret_bits, int n_bits,
                              int n_parties) {
    XORSharing* xs = (XORSharing*)malloc(sizeof(XORSharing));
    assert(xs != NULL);
    xs->n_parties = n_parties;
    xs->n_bits    = n_bits;
    xs->shares    = (uint8_t*)calloc((size_t)(n_parties * n_bits), 1);
    assert(xs->shares != NULL);

    int p, b;
    for (b = 0; b < n_bits; b++) {
        uint8_t xor_sum = 0;
        for (p = 0; p < n_parties - 1; p++) {
            /* Random bit: use a simple LCG-derived bit */
            FieldElem rnd = mpc_field_random();
            xs->shares[p * n_bits + b] = (uint8_t)(rnd & 1);
            xor_sum ^= xs->shares[p * n_bits + b];
        }
        /* Last share completes the XOR sum */
        xs->shares[(n_parties - 1) * n_bits + b] = secret_bits[b] ^ xor_sum;
    }
    return xs;
}

void xor_share_get_party(const XORSharing* xs, int party,
                          uint8_t* out, int n_bits) {
    int b;
    for (b = 0; b < n_bits && b < xs->n_bits; b++) {
        out[b] = xs->shares[party * xs->n_bits + b];
    }
}

void xor_share_reconstruct(const XORSharing* xs, uint8_t* out, int n_bits) {
    int p, b;
    for (b = 0; b < n_bits && b < xs->n_bits; b++) {
        out[b] = 0;
        for (p = 0; p < xs->n_parties; p++) {
            out[b] ^= xs->shares[p * xs->n_bits + b];
        }
    }
}

void xor_share_local_xor(XORSharing* result,
                          const XORSharing* a, const XORSharing* b) {
    /* Local XOR: each party XORs its shares of a and b.
     * This is FREE — no communication needed. */
    assert(a->n_parties == b->n_parties && a->n_bits == b->n_bits);
    result->n_parties = a->n_parties;
    result->n_bits    = a->n_bits;
    result->shares    = (uint8_t*)calloc((size_t)(a->n_parties * a->n_bits), 1);
    int p, bit;
    for (p = 0; p < a->n_parties; p++) {
        for (bit = 0; bit < a->n_bits; bit++) {
            int idx = p * a->n_bits + bit;
            result->shares[idx] = a->shares[idx] ^ b->shares[idx];
        }
    }
}

void xor_share_local_not(XORSharing* result, const XORSharing* a) {
    /* Local NOT: P1 flips its share, others keep theirs.
     * Because NOT(c) = 1 ⊕ c, and 1 can be XOR-shared as (1,0,0,...,0).
     * So P1 flips its share of each bit. */
    result->n_parties = a->n_parties;
    result->n_bits    = a->n_bits;
    result->shares    = (uint8_t*)calloc((size_t)(a->n_parties * a->n_bits), 1);
    int p, bit;
    for (p = 0; p < a->n_parties; p++) {
        for (bit = 0; bit < a->n_bits; bit++) {
            int idx = p * a->n_bits + bit;
            result->shares[idx] = a->shares[idx];
            if (p == 0) {
                result->shares[idx] ^= 1;  /* P1 flips */
            }
        }
    }
}

void xor_share_print(const XORSharing* xs) {
    printf("XOR Sharing (n_parties=%d, bits=%d):\n", xs->n_parties, xs->n_bits);
    int p, b;
    for (p = 0; p < xs->n_parties; p++) {
        printf("  P%d: ", p);
        for (b = xs->n_bits - 1; b >= 0; b--) {
            printf("%d", xs->shares[p * xs->n_bits + b]);
        }
        printf("\n");
    }
}

void xor_share_free(XORSharing* xs) {
    if (!xs) return;
    free(xs->shares);
    free(xs);
}

/* ══════════════════════════════════════════════════════════════
 * 3. SHAMIR THRESHOLD SHARING (Shamir 1979)
 * ══════════════════════════════════════════════════════════════ */

ShamirSharing* shamir_share_create(FieldElem secret, int threshold,
                                    int n_parties) {
    ShamirSharing* ss = (ShamirSharing*)malloc(sizeof(ShamirSharing));
    assert(ss != NULL);
    ss->n_parties = n_parties;
    ss->threshold = threshold;
    ss->secret    = secret;
    ss->coeffs    = (FieldElem*)calloc((size_t)(threshold + 1), sizeof(FieldElem));
    ss->shares    = (FieldElem*)malloc((size_t)n_parties * sizeof(FieldElem));
    assert(ss->coeffs && ss->shares);

    /* f(x) = a_0 + a_1·x + a_2·x^2 + ... + a_t·x^t mod p */
    ss->coeffs[0] = secret;  /* f(0) = secret */
    int c;
    for (c = 1; c <= threshold; c++) {
        ss->coeffs[c] = mpc_field_random();
    }

    /* Evaluate f(i) for i = 1..n */
    int i;
    for (i = 0; i < n_parties; i++) {
        FieldElem x = (FieldElem)(i + 1);  /* evaluation point: i+1 */
        FieldElem y = 0;
        FieldElem x_pow = 1;
        for (c = 0; c <= threshold; c++) {
            /* y += coeffs[c] * x^c mod p */
            FieldElem term = mpc_field_mul(ss->coeffs[c], x_pow);
            y = mpc_field_add(y, term);
            x_pow = mpc_field_mul(x_pow, x);
        }
        ss->shares[i] = y;
    }
    return ss;
}

FieldElem shamir_lagrange_coefficient(int i, const int* indices, int k) {
    /* Compute λ_i = Π_{j≠i} (0 - x_j) / (x_i - x_j)
     * where x_i = indices[i] + 1 (1-indexed evaluation points)
     */
    FieldElem x_i = (FieldElem)(indices[i] + 1);
    FieldElem prod = 1;
    int j;
    for (j = 0; j < k; j++) {
        if (j == i) continue;
        FieldElem x_j = (FieldElem)(indices[j] + 1);

        /* numerator: 0 - x_j = -x_j mod p */
        FieldElem num = mpc_field_neg(x_j);

        /* denominator: x_i - x_j mod p */
        FieldElem den = mpc_field_sub(x_i, x_j);

        /* prod *= num * den^{-1} */
        FieldElem inv_den = mpc_field_inv(den);
        FieldElem term    = mpc_field_mul(num, inv_den);
        prod = mpc_field_mul(prod, term);
    }
    return prod;
}

FieldElem shamir_share_reconstruct(const FieldElem* shares,
                                    const int* indices, int k) {
    /* Reconstruct s = Σ λ_i · share_i mod p */
    FieldElem secret = 0;
    int i;
    for (i = 0; i < k; i++) {
        FieldElem lambda = shamir_lagrange_coefficient(i, indices, k);
        FieldElem term   = mpc_field_mul(lambda, shares[i]);
        secret = mpc_field_add(secret, term);
    }
    return secret;
}

FieldElem shamir_share_reconstruct_full(const ShamirSharing* ss) {
    /* Reconstruct using all shares */
    int* indices = (int*)malloc((size_t)ss->n_parties * sizeof(int));
    int i;
    for (i = 0; i < ss->n_parties; i++) indices[i] = i;
    FieldElem secret = shamir_share_reconstruct(ss->shares, indices,
                                                 ss->threshold + 1);
    free(indices);
    return secret;
}

void shamir_share_add(ShamirSharing* result,
                       const ShamirSharing* a, const ShamirSharing* b) {
    /* Homomorphic addition of two Shamir sharings.
     * Requires same threshold and n_parties.
     * f+g has degree max(deg f, deg g) = max(t,t) = t.
     * Shares can be added locally (linearity of polynomial evaluation). */
    assert(a->n_parties == b->n_parties && a->threshold == b->threshold);
    result->n_parties = a->n_parties;
    result->threshold = a->threshold;
    result->secret    = mpc_field_add(a->secret, b->secret);
    result->coeffs    = (FieldElem*)calloc((size_t)(a->threshold + 1), sizeof(FieldElem));
    result->shares    = (FieldElem*)malloc((size_t)a->n_parties * sizeof(FieldElem));
    assert(result->coeffs && result->shares);

    int i;
    for (i = 0; i < a->n_parties; i++) {
        result->shares[i] = mpc_field_add(a->shares[i], b->shares[i]);
    }
    for (i = 0; i <= a->threshold; i++) {
        result->coeffs[i] = mpc_field_add(a->coeffs[i], b->coeffs[i]);
    }
}

void shamir_share_scalar_mul(ShamirSharing* result,
                              const ShamirSharing* a, FieldElem c) {
    /* Multiplication by a public constant: c · f(x) has same degree as f.
     * Local computation (no communication needed). */
    result->n_parties = a->n_parties;
    result->threshold = a->threshold;
    result->secret    = mpc_field_mul(a->secret, c);
    result->coeffs    = (FieldElem*)calloc((size_t)(a->threshold + 1), sizeof(FieldElem));
    result->shares    = (FieldElem*)malloc((size_t)a->n_parties * sizeof(FieldElem));
    assert(result->coeffs && result->shares);

    int i;
    for (i = 0; i < a->n_parties; i++) {
        result->shares[i] = mpc_field_mul(a->shares[i], c);
    }
    for (i = 0; i <= a->threshold; i++) {
        result->coeffs[i] = mpc_field_mul(a->coeffs[i], c);
    }
}

int shamir_share_validate(const ShamirSharing* ss) {
    /* Verify that shares i (for i=1..n) lie on a degree-t polynomial.
     * Check: pick any t+2 shares, they must be consistent.
     * For simplicity, verify that reconstructing first t+1 matches the rest. */
    if (ss->n_parties <= ss->threshold + 1) return 1; /* not enough for cross-check */

    int* indices = (int*)malloc((size_t)(ss->threshold + 1) * sizeof(int));
    FieldElem* subset = (FieldElem*)malloc((size_t)(ss->threshold + 1) * sizeof(FieldElem));
    int i;
    for (i = 0; i < ss->threshold + 1; i++) {
        indices[i] = i;
        subset[i]  = ss->shares[i];
    }

    FieldElem secret_1 = shamir_share_reconstruct(subset, indices, ss->threshold + 1);

    /* Now use the next t+1 shares (indices 1..t+1) */
    for (i = 0; i < ss->threshold + 1; i++) {
        indices[i] = 1 + i;
        subset[i]  = ss->shares[1 + i];
    }
    FieldElem secret_2 = shamir_share_reconstruct(subset, indices, ss->threshold + 1);

    free(indices);
    free(subset);

    return mpc_field_eq(secret_1, secret_2);
}

void shamir_share_print(const ShamirSharing* ss) {
    printf("Shamir (%d,%d)-threshold Sharing:\n", ss->threshold + 1, ss->n_parties);
    printf("  f(0) = secret = %llu\n", (unsigned long long)ss->secret);
    printf("  Coefficients: ");
    int c;
    for (c = 0; c <= ss->threshold; c++) {
        printf("%llu ", (unsigned long long)ss->coeffs[c]);
    }
    printf("\n");
    int i;
    for (i = 0; i < ss->n_parties; i++) {
        printf("  P%d: f(%d) = %llu\n", i, i + 1, (unsigned long long)ss->shares[i]);
    }
}

void shamir_share_free(ShamirSharing* ss) {
    if (!ss) return;
    free(ss->coeffs);
    free(ss->shares);
    free(ss);
}

/* ══════════════════════════════════════════════════════════════
 * 4. REPLICATED SECRET SHARING (3-party, 2-out-of-3)
 * ══════════════════════════════════════════════════════════════ */

ReplicatedSharing* replicated_share_create(FieldElem secret) {
    ReplicatedSharing* rs = (ReplicatedSharing*)malloc(sizeof(ReplicatedSharing));
    assert(rs != NULL);
    rs->secret = secret;

    /* Pick random r1, r2 ← GF(p). Then:
     *   P0 gets (r1, r2)
     *   P1 gets (r1, secret - r1 - r2)
     *   P2 gets (r2, secret - r1 - r2)
     * Any 2 of 3 can reconstruct — each pair covers all 3 components. */
    FieldElem r1 = mpc_field_random();
    FieldElem r2 = mpc_field_random();
    FieldElem r3 = mpc_field_sub(mpc_field_sub(secret, r1), r2);

    rs->shares[0][0] = r1;  rs->shares[0][1] = r2;   /* P0 */
    rs->shares[1][0] = r1;  rs->shares[1][1] = r3;   /* P1 */
    rs->shares[2][0] = r2;  rs->shares[2][1] = r3;   /* P2 */

    return rs;
}

FieldElem replicated_share_reconstruct(const ReplicatedSharing* rs) {
    /* Using P0 and P1 shares: r1 + r2 + r3 = r1 + (s - r1 - r2) + r2
     * Actually P0 has (r1,r2), P1 has (r1, r3). Together: r1, r2, r3.
     * secret = r1 + r2 + r3. */
    FieldElem sum = mpc_field_add(rs->shares[0][0], rs->shares[0][1]);
    sum = mpc_field_add(sum, rs->shares[1][1]);  /* r1 + r2 + r3 */
    return sum;
}

void replicated_share_print(const ReplicatedSharing* rs) {
    printf("Replicated Sharing (3-party, 2/3):\n");
    printf("  Secret: %llu\n", (unsigned long long)rs->secret);
    printf("  P0: (%llu, %llu)\n",
           (unsigned long long)rs->shares[0][0], (unsigned long long)rs->shares[0][1]);
    printf("  P1: (%llu, %llu)\n",
           (unsigned long long)rs->shares[1][0], (unsigned long long)rs->shares[1][1]);
    printf("  P2: (%llu, %llu)\n",
           (unsigned long long)rs->shares[2][0], (unsigned long long)rs->shares[2][1]);
}

void replicated_share_free(ReplicatedSharing* rs) {
    free(rs);
}

/* ══════════════════════════════════════════════════════════════
 * 5. SHARE CONVERSION
 * ══════════════════════════════════════════════════════════════ */

void convert_shamir_to_additive(const ShamirSharing* ss, AdditiveSharing* as) {
    /* From (t,n)-Shamir to n-out-of-n additive sharing.
     *
     * Shamir shares are polynomial evaluations f(i); their SUM is NOT the secret.
     * Additive shares must SUM to the secret.
     *
     * Conversion: reconstruct the secret from Shamir shares, then create
     * fresh additive shares of it. In a real MPC this is an interactive protocol.
     *
     * For our pedagogical implementation: we reconstruct the secret and
     * re-share additively. */
    FieldElem secret = shamir_share_reconstruct_full(ss);
    as->n_parties = ss->n_parties;
    as->shares    = (FieldElem*)malloc((size_t)ss->n_parties * sizeof(FieldElem));
    as->secret    = secret;

    /* Create additive shares: random for first n-1, last completes sum */
    FieldElem sum = 0;
    int i;
    for (i = 0; i < ss->n_parties - 1; i++) {
        as->shares[i] = mpc_field_random();
        sum = mpc_field_add(sum, as->shares[i]);
    }
    as->shares[ss->n_parties - 1] = mpc_field_sub(secret, sum);
}

void convert_additive_to_shamir(const AdditiveSharing* as,
                                 ShamirSharing* ss, int threshold) {
    /* From additive to Shamir: reconstruct the additive secret,
     * then Shamir-share it with the given threshold.
     * In production: interactive re-sharing protocol. */
    FieldElem secret = additive_share_reconstruct(as);
    ShamirSharing* tmp = shamir_share_create(secret, threshold, as->n_parties);
    memcpy(ss, tmp, sizeof(ShamirSharing));
    /* We can't just free tmp because we memcpy'd the struct.
     * Actually this is fragile — the caller should manage memory.
     * For pedagogical clarity: */
    ss->n_parties = tmp->n_parties;
    ss->threshold = tmp->threshold;
    ss->secret    = tmp->secret;
    ss->coeffs    = tmp->coeffs;
    ss->shares    = tmp->shares;
    /* Don't free tmp's buffers since we stole them */
    free(tmp);
}

/* ══════════════════════════════════════════════════════════════
 * 6. PACKED SECRET SHARING (Franklin-Yung 1992)
 *
 * Packs multiple secrets into a single Shamir-style sharing by
 * placing secrets at multiple evaluation points (not just f(0)).
 * This enables SIMD-style operations on shared data, greatly
 * reducing amortized communication complexity in BGW.
 *
 * L5 Algorithm:
 *   To share k secrets (s_0,...,s_{k-1}) with threshold t:
 *   1. Pick t random coefficients a_1,...,a_t
 *   2. Define f(x) = s_0 + s_1·x + ... + s_{k-1}·x^{k-1} + a_k·x^k + ... + a_t·x^t
 *   3. Share f(i) to party i
 *   Requirement: k ≤ t, and reconstruction needs > t shares
 *
 * Complexity: O(n·t) sharing, O(t²) reconstruction per secret
 *
 * Reference:
 *   Franklin & Yung, CRYPTO 1992: "Communication Complexity of Secure Computation"
 *   Cramer, Damgård, Nielsen (2015) §3.5
 * ══════════════════════════════════════════════════════════════ */

PackedSharing* packed_share_create(const FieldElem* secrets, int n_secrets,
                                    int threshold, int n_parties) {
    PackedSharing* ps = (PackedSharing*)malloc(sizeof(PackedSharing));
    assert(ps != NULL);
    ps->n_secrets = n_secrets;
    ps->n_parties = n_parties;
    ps->threshold = threshold;
    ps->secrets   = (FieldElem*)malloc((size_t)n_secrets * sizeof(FieldElem));
    ps->shares    = (FieldElem**)malloc((size_t)n_parties * sizeof(FieldElem*));
    assert(ps->secrets && ps->shares);

    int i;
    for (i = 0; i < n_secrets; i++) ps->secrets[i] = secrets[i];
    for (i = 0; i < n_parties; i++) {
        ps->shares[i] = (FieldElem*)malloc((size_t)n_secrets * sizeof(FieldElem));
        assert(ps->shares[i] != NULL);
    }

    /* The full packed sharing is complex; for this implementation
     * we store the raw sharing coefficients. Each secret s_j
     * is encoded as f(r_j) for distinct evaluation points r_j.
     * Simplified: we treat n_secrets independent Shamir sharings. */
    int s;
    for (s = 0; s < n_secrets; s++) {
        ShamirSharing* ss = shamir_share_create(secrets[s], threshold, n_parties);
        for (i = 0; i < n_parties; i++) {
            ps->shares[i][s] = ss->shares[i];
        }
        shamir_share_free(ss);
    }
    return ps;
}

int packed_share_reconstruct(const PackedSharing* ps, FieldElem* out) {
    int s;
    for (s = 0; s < ps->n_secrets; s++) {
        /* Reconstruct each secret from all shares */
        FieldElem* col = (FieldElem*)malloc((size_t)ps->n_parties * sizeof(FieldElem));
        int* indices   = (int*)malloc((size_t)ps->n_parties * sizeof(int));
        int i;
        for (i = 0; i < ps->n_parties; i++) {
            col[i]    = ps->shares[i][s];
            indices[i] = i;
        }
        out[s] = shamir_share_reconstruct(col, indices, ps->threshold + 1);
        free(col);
        free(indices);
    }
    return ps->n_secrets;
}

void packed_share_free(PackedSharing* ps) {
    if (!ps) return;
    free(ps->secrets);
    int i;
    for (i = 0; i < ps->n_parties; i++) free(ps->shares[i]);
    free(ps->shares);
    free(ps);
}
