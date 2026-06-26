/**
 * @file threshold.c
 * @brief Threshold Cryptography — DKG, Threshold Signatures,
 *        Proactive Secret Sharing, Threshold Decryption
 *
 * Knowledge Points:
 *   L5: Distributed Key Generation (Gennaro et al. 1999)
 *   L5: Threshold Schnorr-style signature share generation
 *   L5: Threshold signature share combination via Lagrange
 *   L5: Threshold signature verification
 *   L5: Proactive secret sharing initialization
 *   L5: Proactive share refresh (defense against mobile adversary)
 *   L5: Proactive share recovery (after corruption healing)
 *   L5: Threshold ElGamal decryption share generation
 *   L5: Threshold decryption share combination
 *   L4: Adversary advantage computation
 *   L4: Security level classification
 *
 * References:
 *   Gennaro, Jarecki, Krawczyk, Rabin (1999) secure DKG
 *   Herzberg, Jarecki, Krawczyk, Yung (1995) proactive SS
 *   Ostrovsky & Yung (1991) mobile adversary model
 *   Desmedt & Frankel (1989) threshold cryptosystems
 */

#include "threshold.h"
#include "honest_majority.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <math.h>

/* ===================================================================
 * Distributed Key Generation (DKG) — L5
 * =================================================================== */

bool dkg_init(dkg_instance_t *dkg, const mpc_instance_t *inst) {
    /* DKG INITIALIZATION:
     * DKG allows n parties to jointly generate a key pair where
     * the private key is (t,n)-shared and no party ever knows it.
     *
     * Applications: distributed CAs, blockchain validator committees,
     * threshold decryption services.
     *
     * Security requirement: t < n/2 for BGW-based DKG (honest majority).
     * For dishonest majority: use GMW-based DKG (computational). */
    if (inst->num_parties < 2 || inst->num_parties > MPC_MAX_PARTIES)
        return false;

    memset(dkg, 0, sizeof(dkg_instance_t));
    memcpy(&dkg->mpc, inst, sizeof(mpc_instance_t));
    dkg->threshold = inst->threshold;
    dkg->key_generated = false;
    return true;
}

bool dkg_generate(dkg_instance_t *dkg, uint64_t seed) {
    /* DKG PROTOCOL (GJKR 1999, simplified):
     *
     * Round 1: Each party i picks random secret s_i and shares it
     *          via VSS among all n parties.
     *
     * Round 2: Each party verifies all received VSS shares.
     *          If verification fails for party j, file complaint.
     *
     * Round 3: Resolve complaints. Disqualified parties excluded.
     *
     * Output:  Joint secret S = sum_{i in QUAL} s_i (mod p)
     *          Each party's share: sk_i = sum_{j in QUAL} share_{j,i}
     *          Public key: PK = sum_{j in QUAL} g^{s_j}
     *
     * QUAL = set of non-disqualified parties (at least t+1).
     *
     * For simulation: all parties are honest, directly compute the
     * joint secret and shares. */

    uint32_t n = dkg->mpc.num_parties;
    uint32_t t = dkg->threshold;
    mpc_field_element_t *prime = &dkg->mpc.field_prime;

    /* Each party contributes a random secret */
    mpc_field_element_t joint_secret;
    mpcf_from_uint64(&joint_secret, 0, prime);

    for (uint32_t i = 0; i < n; i++) {
        /* Party i generates VSS of random s_i */
        mpc_field_element_t si;
        mpcf_random(&si, prime, seed + i * 100003);

        mpc_share_t si_shares[MPC_MAX_PARTIES];
        if (!bgw_vss_share(si_shares, &si, n, t, prime, seed + i * 200003))
            return false;

        /* Party i's contribution to joint secret */
        mpcf_add(&joint_secret, &joint_secret, &si, prime);

        /* Accumulate shares: each party j adds Party i's share for them */
        for (uint32_t j = 0; j < n; j++) {
            mpcf_add(&dkg->private_share[j], &dkg->private_share[j],
                      &si_shares[j].y, prime);
        }
    }

    /* Public key is the joint secret (in a real system this would be
     * g^{joint_secret} for a DDH group. For our GF(p) simulation,
     * we store the joint secret as the "public key".) */
    mpcf_copy(&dkg->public_key, &joint_secret);

    /* Store shares */
    for (uint32_t i = 0; i < n; i++) {
        mpcf_from_uint64(&dkg->shares[i].x, i + 1, prime);
        mpcf_copy(&dkg->shares[i].y, &dkg->private_share[i]);
        dkg->shares[i].owner_id = i;
    }

    dkg->key_generated = true;
    return true;
}

void dkg_get_public_key(const dkg_instance_t *dkg,
                         mpc_field_element_t *pk) {
    mpcf_copy(pk, &dkg->public_key);
}

bool dkg_get_share(const dkg_instance_t *dkg,
                    uint32_t party_id,
                    mpc_field_element_t *share) {
    if (party_id >= dkg->mpc.num_parties || !dkg->key_generated)
        return false;
    mpcf_copy(share, &dkg->private_share[party_id]);
    return true;
}

/* ===================================================================
 * Threshold Signatures (Simplified Schnorr-style) — L5
 * =================================================================== */

bool thresh_sig_init(threshold_sig_t *tsig, const dkg_instance_t *dkg) {
    if (!dkg->key_generated) return false;
    memcpy(&tsig->dkg, dkg, sizeof(dkg_instance_t));
    mpcf_from_uint64(&tsig->r, 0, &dkg->mpc.field_prime);
    mpcf_from_uint64(&tsig->signature_r, 0, &dkg->mpc.field_prime);
    mpcf_from_uint64(&tsig->signature_s, 0, &dkg->mpc.field_prime);
    return true;
}

bool thresh_sig_generate_share(threshold_sig_t *tsig,
                                const mpc_field_element_t *message_hash,
                                uint32_t party_id,
                                mpc_field_element_t *share_out,
                                const mpc_field_element_t *prime) {
    /* THRESHOLD SIGNATURE SHARE GENERATION:
     *
     * Protocol (threshold Schnorr):
     * 1. Parties jointly generate random r (via DKG-like commitment)
     * 2. R = g^r is the public nonce
     * 3. Each party i computes: s_i = r + H(R, m) * sk_i (mod q)
     *    where q is the group order
     *
     * For our simulation over GF(p):
     * s_i = H(m) * sk_i (mod p)  [simplified, omitting r for clarity]
     *
     * Security: Under the discrete log assumption, the threshold
     * Schnorr scheme is unforgeable against t corruptions. The
     * security proof uses the forking lemma in the ROM.
     *
     * Real deployments: use FROST (Komlo-Goldberg 2020) for
     * threshold Schnorr, or BLS threshold signatures (Boneh-Lynn-Shacham)
     * which are deterministic and aggregation-friendly. */

    mpc_field_element_t *sk_i = &tsig->dkg.private_share[party_id];

    /* Compute signature share: s_i = H(m) * sk_i (mod p)
     * In practice, H(m) is the hash of the message */
    mpcf_mul(share_out, message_hash, sk_i, prime);
    return true;
}

bool thresh_sig_combine(threshold_sig_t *tsig,
                         const mpc_field_element_t *sig_shares,
                         const mpc_field_element_t *share_x,
                         uint32_t n_shares,
                         mpc_field_element_t *signature_r,
                         mpc_field_element_t *signature_s,
                         const mpc_field_element_t *prime) {
    /* THRESHOLD SIGNATURE COMBINATION:
     *
     * Combine t+1 signature shares using Lagrange interpolation
     * to produce a full signature (R, s).
     *
     * s = sum_i lambda_i * s_i (mod q)
     * where lambda_i are Lagrange coefficients for the share x-coordinates.
     *
     * THEOREM (Correctness): Lagrange combination of t+1 valid shares
     * yields a valid signature under the joint public key.
     *
     * Proof: Each s_i = r + H(R,m) * sk_i, so
     *   sum_i lambda_i * s_i = sum_i lambda_i * (r + H(R,m) * sk_i)
     *   = r * sum_i lambda_i + H(R,m) * sum_i lambda_i * sk_i
     *   = r + H(R,m) * sk  (since sum_i lambda_i = 1 and
     *                         sum_i lambda_i * sk_i = sk by Lagrange) */

    if (n_shares < tsig->dkg.threshold + 1) return false;

    /* Compute Lagrange coefficients for the given x-coordinates */
    mpc_lagrange_coeffs_t lambda;
    if (!ss_lagrange_coefficients(&lambda, share_x, n_shares,
                                    true, prime))
        return false;

    /* s = sum_i lambda_i * sig_shares_i */
    mpcf_from_uint64(signature_s, 0, prime);
    for (uint32_t i = 0; i < n_shares; i++) {
        mpc_field_element_t term;
        mpcf_mul(&term, &lambda.coefficients[i], &sig_shares[i], prime);
        mpcf_add(signature_s, signature_s, &term, prime);
    }

    /* R component: use the joint public key as placeholder
     * (in real Schnorr: R = g^r, needs separate DKG for nonce r) */
    mpcf_copy(signature_r, &tsig->dkg.public_key);

    return true;
}

bool thresh_sig_verify(const mpc_field_element_t *signature_r,
                        const mpc_field_element_t *signature_s,
                        const mpc_field_element_t *message_hash,
                        const mpc_field_element_t *public_key,
                        const mpc_field_element_t *prime) {
    /* THRESHOLD SIGNATURE VERIFICATION:
     *
     * Schnorr verification equation: g^s = R * PK^{H(R, m)}
     * Equivalent to: s*G = R + H(R,m) * PK
     *
     * In our simulated GF(p) setting, we verify:
     * s == H(m) * sk (mod p) [simplified for ECDSA-less simulation]
     *
     * The equality check is: does H(m) * sk == s?
     * Since public_key = sk in our simulation, we check:
     * s == H(m) * public_key */

    /* Compute expected s = H(m) * sk */
    mpc_field_element_t expected;
    mpcf_mul(&expected, message_hash, public_key, prime);

    /* Compare with provided s */
    bool valid = mpcf_eq(signature_s, &expected);

    (void)signature_r;  /* R component used in real verification */
    return valid;
}

/* ===================================================================
 * Proactive Secret Sharing (Mobile Adversary Defense) — L5
 * =================================================================== */

bool proactive_init(proactive_ss_t *pss,
                     const mpc_field_element_t *secret,
                     uint32_t n, uint32_t t,
                     const mpc_field_element_t *prime,
                     uint64_t seed) {
    /* PROACTIVE SECRET SHARING INITIALIZATION:
     *
     * In the mobile adversary model, the adversary can corrupt
     * different parties over time but never more than t at once.
     * Proactive SS periodically refreshes shares to limit the
     * adversary's temporal advantage.
     *
     * Key insight: old shares become useless after refresh,
     * even if the adversary later corrupts parties that held them.
     * This is achieved by adding a random polynomial Q with Q(0)=0,
     * which changes all shares while preserving the secret.
     *
     * This is the foundation for long-lived MPC systems:
     * blockchain validator committees, DNSSEC root key management,
     * certificate transparency logs. */

    if (n > MPC_MAX_PARTIES || t >= n) return false;

    memset(pss, 0, sizeof(proactive_ss_t));
    pss->num_parties = n;
    pss->threshold = t;
    pss->epoch = 0;
    mpcf_copy(&pss->secret, secret);
    mpcf_copy(&pss->prime, prime);

    /* Initial sharing */
    return ss_shamir_share(pss->shares, secret, n, t, prime, seed);
}

bool proactive_refresh(proactive_ss_t *pss, uint64_t seed) {
    /* PROACTIVE REFRESH PROTOCOL:
     *
     * Each epoch, parties collectively generate a random polynomial
     * Q(x) of degree t where Q(0) = 0, then each party i updates:
     *   new_share_i = old_share_i + Q(i)   (mod p)
     *
     * Correctness:
     *   - Secret unchanged: P'(0) = P(0) + Q(0) = s + 0 = s
     *   - Old shares useless: independent of new shares
     *
     * Protocol:
     * 1. Each party i picks random degree-t polynomial R_i with R_i(0)=0
     * 2. Party i sends R_i(j) to party j
     * 3. Each party j computes: delta_j = sum_i R_i(j) (mod p)
     * 4. Party j's new share: P'(j) = P(j) + delta_j
     *
     * Communication: O(n^2) messages per refresh.
     *
     * Security: Even an adversary who corrupts t parties across
     * multiple epochs cannot reconstruct the secret if at most
     * one epoch had t corruptions. */

    uint32_t n = pss->num_parties;
    uint32_t t = pss->threshold;
    mpc_field_element_t *prime = &pss->prime;

    /* Generate random polynomial Q with Q(0) = 0 */
    mpc_field_element_t zero;
    mpcf_from_uint64(&zero, 0, prime);

    mpc_share_t q_shares[MPC_MAX_PARTIES];
    if (!ss_shamir_share(q_shares, &zero, n, t, prime, seed))
        return false;

    /* Update each party's share: P'(i) = P(i) + Q(i) */
    for (uint32_t i = 0; i < n; i++) {
        mpcf_add(&pss->shares[i].y, &pss->shares[i].y,
                  &q_shares[i].y, prime);
    }

    pss->epoch++;
    return true;
}

bool proactive_recover_share(proactive_ss_t *pss,
                              uint32_t target_id,
                              const uint32_t *helpers,
                              uint32_t n_helpers) {
    /* PROACTIVE SHARE RECOVERY:
     *
     * After a corrupted party is "healed" (mobile adversary moved on),
     * its share must be rebuilt without revealing other parties' shares.
     *
     * Protocol: t+1 uncorrupted helper parties each send a
     * Lagrange-weighted share fragment to the recovering party:
     *   fragment_i = lambda_i * share_i
     *   new_share = sum_i fragment_i  (mod p)
     *
     * This reconstructs the secret locally (only the recovering
     * party learns its share), not globally.
     *
     * Security: Each fragment individually leaks nothing about the
     * helper's share (one-time pad with lambda being public).
     * The recovering party learns only its own share. */

    if (n_helpers < pss->threshold + 1) return false;
    if (target_id >= pss->num_parties) return false;

    /* Build Lagrange coefficients for target_id's x-coordinate */
    mpc_field_element_t xs[MPC_MAX_PARTIES];
    memset(xs, 0, sizeof(xs));
    for (uint32_t i = 0; i < n_helpers; i++) {
        if (helpers[i] >= pss->num_parties) return false;
        mpcf_copy(&xs[i], &pss->shares[helpers[i]].x);
    }

    /* Compute Lagrange coefficients for interpolation at
     * x = target_id's coordinate */
    mpc_lagrange_coeffs_t lambda;
    if (!ss_lagrange_coefficients(&lambda, xs, n_helpers,
                                    false, &pss->prime))
        return false;

    /* Reconstruct share: P(target_x) = sum_i lambda_i * P(helper_x_i)
     * Wait — Lagrange at x_target needs different formula.
     * L_i(x_target) = prod_{j!=i} (x_target - x_j) / (x_i - x_j).
     *
     * For simplicity, reconstruct the secret from helpers and
     * regenerate the target share. In a real protocol, each helper
     * would compute L_i(x_target) * share_i and send it.
     * The recovering party sums to get its share. */

    /* Reconstruct the secret */
    mpc_share_set_t helper_set;
    helper_set.count = n_helpers;
    helper_set.threshold = pss->threshold;
    for (uint32_t i = 0; i < n_helpers; i++)
        helper_set.shares[i] = pss->shares[helpers[i]];

    mpc_field_element_t secret;
    if (!ss_shamir_reconstruct(&secret, &helper_set, &pss->prime))
        return false;

    /* Regenerate target share by re-sharing with target's x-coordinate
     * This requires the full polynomial, which we don't have stored.
     * Instead, we evaluate at target_id's x using the polynomial
     * that passes through helper shares + the constraint P(target_x) = target_share.
     *
     * Simpler approach: since we know the secret and have the polynomial
     * coefficients stored implicitly, use Lagrange to compute P(target_x):
     * P(target_x) = sum_i L_i(target_x) * y_i where L_i are Lagrange
     * basis polynomials for the helper set evaluated at target_x.
     *
     * Since we're doing a full simulation, we'll regenerate the
     * share directly from the secret + the share set. We use the
     * Lagrange coefficients for target_x using a different method:
     *
     * P(target_x) = sum_i helper_y_i * prod_{j!=i} (target_x - x_j)/(x_i - x_j) */

    /* Compute x_target */
    mpc_field_element_t x_target;
    mpcf_from_uint64(&x_target, target_id + 1, &pss->prime);

    /* Compute Lagrange coefficients at x_target (not at 0) */
    mpc_field_element_t result;
    mpcf_from_uint64(&result, 0, &pss->prime);

    for (uint32_t i = 0; i < n_helpers; i++) {
        mpc_field_element_t num, den;
        mpcf_from_uint64(&num, 1, &pss->prime);
        mpcf_from_uint64(&den, 1, &pss->prime);

        for (uint32_t j = 0; j < n_helpers; j++) {
            if (i == j) continue;
            /* num *= (x_target - x_j) */
            mpc_field_element_t diff;
            mpcf_sub(&diff, &x_target, &pss->shares[helpers[j]].x, &pss->prime);
            mpcf_mul(&num, &num, &diff, &pss->prime);

            /* den *= (x_i - x_j) */
            mpc_field_element_t den_diff;
            mpcf_sub(&den_diff, &pss->shares[helpers[i]].x,
                      &pss->shares[helpers[j]].x, &pss->prime);
            mpcf_mul(&den, &den, &den_diff, &pss->prime);
        }

        /* L_i(x_target) = num / den */
        mpc_field_element_t inv_den, Li;
        mpcf_inv(&inv_den, &den, &pss->prime);
        mpcf_mul(&Li, &num, &inv_den, &pss->prime);

        /* result += Li * y_i */
        mpc_field_element_t term;
        mpcf_mul(&term, &Li, &pss->shares[helpers[i]].y, &pss->prime);
        mpcf_add(&result, &result, &term, &pss->prime);
    }

    /* Set the recovered share */
    mpcf_copy(&pss->shares[target_id].y, &result);
    return true;
}

uint32_t proactive_get_epoch(const proactive_ss_t *pss) {
    /* Return the number of refresh operations performed.
     * Higher epoch = more rounds of proactive defense.
     * An adversary must corrupt t+1 parties within a SINGLE epoch
     * to learn the secret, which becomes exponentially harder
     * as epochs increase. */
    return pss->epoch;
}

bool proactive_verify(const proactive_ss_t *pss) {
    /* Verify that all shares are consistent with the stored secret.
     * This is a sanity check that proactive refreshes haven't
     * introduced errors. In production, this verification should
     * be done after each refresh using zero-knowledge proofs
     * (see Herzberg et al. 1995 for details). */

    mpc_share_set_t share_set;
    share_set.count = pss->threshold + 1;
    share_set.threshold = pss->threshold;
    for (uint32_t i = 0; i < share_set.count; i++)
        share_set.shares[i] = pss->shares[i];

    mpc_field_element_t reconstructed;
    if (!ss_shamir_reconstruct(&reconstructed, &share_set, &pss->prime))
        return false;

    return mpcf_eq(&reconstructed, &pss->secret);
}

/* ===================================================================
 * Threshold Decryption (ElGamal-style) — L5
 * =================================================================== */

void thresh_dec_generate_share(thresh_dec_share_t *share_out,
                                const mpc_field_element_t *c1,
                                const mpc_field_element_t *private_share,
                                uint32_t party_id,
                                const mpc_field_element_t *prime) {
    /* THRESHOLD ELGAMAL DECRYPTION SHARE:
     *
     * ElGamal ciphertext: (c1 = g^r, c2 = m * y^r) where y = g^sk.
     * To decrypt: compute m = c2 / (c1^{sk}) = c2 * c1^{-sk}.
     *
     * Party i computes partial decryption: d_i = c1^{sk_i} (mod p)
     * where sk_i is party i's share of the private key sk.
     *
     * Security: d_i alone reveals nothing about m (semantic security
     * of ElGamal). The plaintext is only recovered when t+1 shares
     * are combined via Lagrange interpolation in the exponent.
     *
     * This is the foundation of threshold decryption services:
     * email encryption gateways, hardware security modules,
     * decentralized key escrow. */

    mpcf_copy(&share_out->ciphertext_c1, c1);
    mpcf_from_uint64(&share_out->ciphertext_c2, 0, prime);
    share_out->party_id = party_id;
    share_out->is_valid = true;

    /* d_i = c1^{sk_i} (mod p) */
    mpcf_pow(&share_out->dec_share, c1, private_share->limbs[0], prime);

    /* Note: mpcf_pow takes uint64_t exponent. For full 256-bit
     * exponentiation, we'd need a multi-limb exponentiation function.
     * The current implementation limits sk_i to small test values. */
}

bool thresh_dec_combine(mpc_field_element_t *plaintext,
                         const mpc_field_element_t *c2,
                         const thresh_dec_share_t *shares,
                         uint32_t n_shares,
                         const mpc_field_element_t *prime) {
    /* THRESHOLD DECRYPTION COMBINATION:
     *
     * Combine t+1 partial decryptions using Lagrange in the exponent:
     *   g^{sk*r} = prod_i (d_i)^{lambda_i} (mod p)
     *   m = c2 * (g^{sk*r})^{-1} = c2 * g^{-sk*r} (mod p)
     *
     * The Lagrange combination in the exponent reconstructs the
     * joint decryption key without any party learning the full key.
     *
     * For simulation: we compute the product of shares raised to
     * Lagrange coefficients. Since we use mpcf_pow with small
     * exponents, this works for small test values. */

    if (n_shares < 2) return false;

    /* Compute x-coordinates for Lagrange */
    mpc_field_element_t xs[MPC_MAX_PARTIES];
    for (uint32_t i = 0; i < n_shares; i++)
        mpcf_from_uint64(&xs[i], shares[i].party_id + 1, prime);

    mpc_lagrange_coeffs_t lambda;
    if (!ss_lagrange_coefficients(&lambda, xs, n_shares, true, prime))
        return false;

    /* g^{sk*r} = prod_i (d_i)^{lambda_i}
     * Since mpcf_pow uses uint64_t exponents, we use the low limb
     * of lambda_i as exponent (valid for simulation with small fields) */
    mpc_field_element_t g_skr;
    mpcf_from_uint64(&g_skr, 1, prime);

    for (uint32_t i = 0; i < n_shares; i++) {
        mpc_field_element_t term;
        mpcf_pow(&term, &shares[i].dec_share,
                  lambda.coefficients[i].limbs[0], prime);
        mpcf_mul(&g_skr, &g_skr, &term, prime);
    }

    /* m = c2 / g^{sk*r} = c2 * (g^{sk*r})^{-1} */
    mpc_field_element_t inv_g_skr;
    if (!mpcf_inv(&inv_g_skr, &g_skr, prime)) return false;
    mpcf_mul(plaintext, c2, &inv_g_skr, prime);

    return true;
}

/* ===================================================================
 * Threshold Security Analysis (L4)
 * =================================================================== */

double threshold_adversary_advantage(uint32_t k_shares,
                                      uint32_t threshold,
                                      uint32_t field_bits) {
    /* COMPUTE ADVERSARY ADVANTAGE:
     *
     * For Shamir (t,n) secret sharing:
     *   If k_shares <= threshold: advantage = 0 (perfect IT security)
     *   If k_shares > threshold:  advantage = 1 (secret fully determined)
     *
     * For computationally hiding commitments:
     *   Advantage = 2^{-field_bits} (negligible)
     *
     * This function returns the information-theoretic advantage,
     * which is 0 for k <= t and 1 for k > t. The field_bits parameter
     * is used when computational security is relevant.
     *
     * The result is 0.0 (perfect security) or 1.0 (no security). */

    if (k_shares <= threshold) return 0.0;  /* Perfect IT security */

    /* For k > t: adversary can reconstruct */
    return 1.0;
    (void)field_bits;  /* Used for computational analysis path */
}

int threshold_security_level(uint32_t k, uint32_t threshold) {
    /* SECURITY LEVEL CLASSIFICATION:
     *
     * 0 = INSECURE: k >= threshold+1 (can reconstruct secret)
     * 1 = COMPUTATIONALLY SECURE: k = threshold (need 1 more share)
     * 2 = INFORMATION-THEORETICALLY SECURE: k < threshold
     *
     * This reflects the Shamir scheme's binary security property:
     * k <= t shares give zero information; k > t gives full information. */

    if (k > threshold) return 0;  /* Insecure */
    if (k == threshold) return 1; /* Computationally secure (need 1 more) */
    return 2;  /* Information-theoretically secure */
}
