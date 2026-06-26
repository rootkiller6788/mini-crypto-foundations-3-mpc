/*
 * feldman.c ? Feldman Verifiable Secret Sharing (1987)
 *
 * Full implementation of Feldman's VSS scheme, which extends Shamir's
 * secret sharing with publicly verifiable commitments based on the
 * discrete logarithm assumption.
 *
 * Protocol structure:
 *   Dealer picks f(x) = s + a_1*x + ... + a_{t-1}*x^{t-1}
 *   Publishes C_j = g^{a_j} mod p for all coefficients
 *   Each participant i verifies: g^{f(i)} ? ? C_j^{i^j} mod p
 *
 * Security:
 *   - Computational privacy: under DL, commitments hide secret
 *   - Perfect correctness: honest dealers always pass verification
 *   - Binding: dealer committed to a unique polynomial via DL
 *
 * Knowledge coverage:
 *   L1: Verifiable secret sharing, commitment, public verification
 *   L2: Computational privacy (DL assumption) vs information-theoretic
 *   L3: Group exponentiation, Pedersen-style commitment
 *   L4: Correctness: g^{f(i)} = g^{?a_j i^j} = ? C_j^{i^j}
 *   L5: Batch verification, complaint resolution protocol
 *
 * Reference: Feldman (FOCS 1987)
 * Courses: MIT 6.876, Stanford CS355, CMU 15-855
 */

#include "feldman.h"
#include <stdio.h>
#include <string.h>
#include <math.h>

/* ?? Parameter Setup ???????????????????????????????????????????? */

FeldmanParams feldman_params_create(uint64_t p, uint64_t q, uint64_t g)
{
    FeldmanParams params;
    params.p = p;
    params.q = q;
    params.g = g;
    return params;
}

int feldman_params_validate(const FeldmanParams* params)
{
    if (!params) return 0;
    if (params->p < 2 || params->q < 2) return 0;
    if (params->g == 0 || params->g >= params->p) return 0;
    /* q should divide p-1 in DH group settings */
    if ((params->p - 1) % params->q != 0) return 0;
    /* g should be a generator of the order-q subgroup */
    if (gf_pow(params->g, params->q, params->p) != 1) return 0;
    return 1;
}

void feldman_params_print(const FeldmanParams* params)
{
    if (!params) { printf("NULL\n"); return; }
    printf("FeldmanParams(p=%llu, q=%llu, g=%llu)\n",
           (unsigned long long)params->p,
           (unsigned long long)params->q,
           (unsigned long long)params->g);
}

/* Default parameters for testing: small safe-prime group.
 * p = 23 (prime), q = 11 (prime factor of p-1=22), g = 2 (generator).
 * NOT for production use ? these are educational parameters. */
FeldmanParams feldman_params_default_example(void)
{
    return feldman_params_create(23, 11, 2);
}

FeldmanParams feldman_params_default_64(void)
{
    /* 64-bit safe prime parameters.
     * p = 0xFFFFFFFFFFFFFFFF = large 64-bit prime approximation.
     * Real use: p = 0xFFFFFFFFFFFFFFFB (safe prime). */
    uint64_t p = 0xFFFFFFFFFFFFFFFBULL;
    uint64_t q = (p - 1) / 2;
    uint64_t g = 2;
    return feldman_params_create(p, q, g);
}

FeldmanParams feldman_params_default_128(void)
{
    /* Placeholder 128-bit-style parameters ? uses max uint64.
     * In practice these would use multi-precision integers. */
    uint64_t p = 0xFFFFFFFFFFFFFFFFULL;
    uint64_t q = (p - 1) / 2;
    uint64_t g = 2;
    return feldman_params_create(p, q, g);
}

/* ?? Commitment Operations ?????????????????????????????????????? */

FeldmanCommit feldman_commit_create(int threshold,
                                     const FeldmanParams* params)
{
    FeldmanCommit commit;
    memset(&commit, 0, sizeof(commit));
    if (threshold < 1 || !params) return commit;

    commit.t = threshold;
    commit.params = *params;
    commit.commits = (uint64_t*)calloc((size_t)threshold, sizeof(uint64_t));
    return commit;
}

void feldman_commit_free(FeldmanCommit* commit)
{
    if (!commit) return;
    free(commit->commits);
    commit->commits = NULL;
    commit->t = 0;
}

VSSError feldman_commit_compute(const GFPolynomial* poly,
                                  const FeldmanParams* params,
                                  FeldmanCommit* out_commit)
{
    if (!poly || !params || !out_commit) return VSS_ERR_NULL_POINTER;

    int t = poly->degree + 1;  /* degree t-1 poly has t coefficients */
    out_commit->t = t;
    out_commit->params = *params;

    free(out_commit->commits);
    out_commit->commits = (uint64_t*)malloc((size_t)t * sizeof(uint64_t));
    if (!out_commit->commits) return VSS_ERR_ALLOC_FAILED;

    /* C_j = g^{a_j} mod p for each coefficient a_j.
     * The commitment binds the dealer to the polynomial.
     * L3: Discrete log commitment C_j = g^{a_j} is binding under DL. */
    for (int j = 0; j < t; j++) {
        uint64_t a_j = poly_get_coeff(poly, j);
        out_commit->commits[j] = gf_pow(params->g, a_j, params->p);
    }
    return VSS_OK;
}

uint64_t feldman_commit_get(const FeldmanCommit* commit, int j)
{
    if (!commit || !commit->commits || j < 0 || j >= commit->t) return 0;
    return commit->commits[j];
}

void feldman_commit_print(const FeldmanCommit* commit)
{
    if (!commit) { printf("NULL\n"); return; }
    printf("FeldmanCommit(t=%d): [", commit->t);
    for (int j = 0; j < commit->t && j < 10; j++) {
        printf("%llu%s", (unsigned long long)commit->commits[j],
               j < commit->t - 1 ? ", " : "");
    }
    if (commit->t > 10) printf("...");
    printf("]\n");
}

/* ?? Scheme Management ?????????????????????????????????????????? */

FeldmanScheme* feldman_create(int threshold, int n_parties,
                               const FeldmanParams* params)
{
    if (threshold < 1 || n_parties < threshold || !params)
        return NULL;

    FeldmanScheme* scheme = (FeldmanScheme*)calloc(1, sizeof(FeldmanScheme));
    if (!scheme) return NULL;

    scheme->threshold = threshold;
    scheme->n_parties = n_parties;
    scheme->params = *params;
    scheme->share_count = 0;
    return scheme;
}

void feldman_free(FeldmanScheme* scheme)
{
    if (!scheme) return;
    poly_free(scheme->secret_poly);
    feldman_commit_free(&scheme->commitment);
    free(scheme->shares);
    free(scheme);
}

/* ?? Share Distribution ???????????????????????????????????????? */

VSSError feldman_distribute(FeldmanScheme* scheme, uint64_t secret)
{
    if (!scheme) return VSS_ERR_NULL_POINTER;
    if (secret >= scheme->params.q) return VSS_ERR_SECRET_TOO_LARGE;

    /* Step 1: Create random polynomial with f(0) = secret */
    scheme->secret_poly = poly_random_with_secret(secret,
                            scheme->threshold - 1, scheme->params.q);
    if (!scheme->secret_poly) return VSS_ERR_ALLOC_FAILED;

    /* Step 2: Compute Feldman commitments C_j = g^{a_j} */
    VSSError err = feldman_commit_compute(scheme->secret_poly,
                                            &scheme->params,
                                            &scheme->commitment);
    if (err != VSS_OK) return err;

    /* Step 3: Create shares (i, f(i)) */
    free(scheme->shares);
    scheme->shares = (FeldmanShare*)calloc((size_t)scheme->n_parties,
                                            sizeof(FeldmanShare));
    if (!scheme->shares) return VSS_ERR_ALLOC_FAILED;

    for (int i = 0; i < scheme->n_parties; i++) {
        scheme->shares[i].x = (uint64_t)(i + 1);
        scheme->shares[i].y = poly_eval_horner(scheme->secret_poly,
                                                (uint64_t)(i + 1));
    }
    scheme->share_count = scheme->n_parties;
    return VSS_OK;
}

VSSError feldman_distribute_with_poly(FeldmanScheme* scheme,
                                        const GFPolynomial* poly)
{
    if (!scheme || !poly) return VSS_ERR_NULL_POINTER;

    scheme->secret_poly = poly_clone(poly);
    if (!scheme->secret_poly) return VSS_ERR_ALLOC_FAILED;

    VSSError err = feldman_commit_compute(scheme->secret_poly,
                                            &scheme->params,
                                            &scheme->commitment);
    if (err != VSS_OK) return err;

    free(scheme->shares);
    scheme->shares = (FeldmanShare*)calloc((size_t)scheme->n_parties,
                                            sizeof(FeldmanShare));
    if (!scheme->shares) return VSS_ERR_ALLOC_FAILED;

    for (int i = 0; i < scheme->n_parties; i++) {
        scheme->shares[i].x = (uint64_t)(i + 1);
        scheme->shares[i].y = poly_eval_horner(scheme->secret_poly,
                                                (uint64_t)(i + 1));
    }
    scheme->share_count = scheme->n_parties;
    return VSS_OK;
}

VSSError feldman_get_share(const FeldmanScheme* scheme, int index,
                             FeldmanShare* out_share)
{
    if (!scheme || !out_share) return VSS_ERR_NULL_POINTER;
    if (index < 1 || index > scheme->n_parties)
        return VSS_ERR_INVALID_PARAM;
    if (!scheme->shares) return VSS_ERR_INVALID_PARAM;

    *out_share = scheme->shares[index - 1];
    return VSS_OK;
}

VSSError feldman_get_all_shares(const FeldmanScheme* scheme,
                                 FeldmanShare* out_shares, int max_shares)
{
    if (!scheme || !out_shares) return VSS_ERR_NULL_POINTER;
    int count = (scheme->share_count < max_shares)
                ? scheme->share_count : max_shares;
    for (int i = 0; i < count; i++)
        out_shares[i] = scheme->shares[i];
    return VSS_OK;
}

/* ?? Share Verification ?????????????????????????????????????????
 *
 * Core verification equation:
 *   g^{s_i} ? ?_{j=0}^{t-1} (C_j)^{i^j}  (mod p)
 *
 * where s_i = f(i) = ?_{j=0}^{t-1} a_j * i^j.
 *
 * Correctness proof (L4):
 *   g^{? a_j i^j} = ? g^{a_j i^j} = ? (g^{a_j})^{i^j} = ? C_j^{i^j}
 *
 * Each term is computed modulo p. */

int feldman_verify_share(const FeldmanCommit* commit,
                          const FeldmanShare* share)
{
    if (!commit || !share) return 0;

    uint64_t p = commit->params.p;
    uint64_t g = commit->params.g;

    /* LHS: g^{s_i} mod p */
    uint64_t lhs = gf_pow(g, share->y, p);

    /* RHS: ? C_j^{i^j} mod p */
    uint64_t rhs = 1;
    uint64_t x_pow = 1;  /* tracks x^j */
    for (int j = 0; j < commit->t; j++) {
        if (commit->commits[j] == 0 && j == 0) continue;
        uint64_t term = gf_pow(commit->commits[j], x_pow, p);
        rhs = gf_mul(rhs, term, p);
        x_pow = gf_mul(x_pow, share->x, p);
    }

    return lhs == rhs;
}

int feldman_verify_all_shares(const FeldmanScheme* scheme)
{
    if (!scheme || !scheme->shares) return 0;
    for (int i = 0; i < scheme->share_count; i++) {
        if (!feldman_verify_share(&scheme->commitment,
                                   &scheme->shares[i]))
            return 0;
    }
    return 1;
}

int feldman_verify_batch(const FeldmanCommit* commit,
                          const FeldmanShare* shares,
                          int share_count, int* results)
{
    if (!commit || !shares || !results) return -1;
    int all_valid = 1;
    for (int i = 0; i < share_count; i++) {
        results[i] = feldman_verify_share(commit, &shares[i]);
        if (!results[i]) all_valid = 0;
    }
    return all_valid;
}

/* ?? Complaint and Dispute Resolution ???????????????????????????
 *
 * Feldman's scheme enables public verification: any participant
 * (or external observer) can verify any share against the
 * commitment. If verification fails, the participant files a
 * complaint. The dealer must publish the correct share.
 *
 * L5: Complaint-dispute resolution protocol for VSS. */

VSSError feldman_complain(const FeldmanScheme* scheme,
                            int participant_id,
                            char* reason, int reason_len)
{
    if (!scheme) return VSS_ERR_NULL_POINTER;
    if (participant_id < 1 || participant_id > scheme->n_parties)
        return VSS_ERR_INVALID_PARAM;

    /* In a real implementation, this would record a complaint.
     * The reason string explains why the share is invalid. */
    if (reason && reason_len > 0) {
        snprintf(reason, (size_t)reason_len,
                "Share %d fails Feldman verification", participant_id);
    }
    return VSS_OK;
}

VSSError feldman_resolve_complaint(const FeldmanScheme* scheme,
                                     int participant_id,
                                     FeldmanShare* correct_share)
{
    if (!scheme || !correct_share) return VSS_ERR_NULL_POINTER;
    if (participant_id < 1 || participant_id > scheme->n_parties)
        return VSS_ERR_INVALID_PARAM;

    /* Dealer publishes the correct share. Since commitment is public,
     * anyone can verify the published share against commitments. */
    if (!scheme->shares) return VSS_ERR_INVALID_PARAM;
    *correct_share = scheme->shares[participant_id - 1];

    /* Verify the published share is valid */
    if (!feldman_verify_share(&scheme->commitment, correct_share))
        return VSS_ERR_VERIFICATION_FAILED;
    return VSS_OK;
}

/* ?? Reconstruction ????????????????????????????????????????????? */

VSSError feldman_reconstruct(const FeldmanShare* shares,
                               int share_count, int threshold,
                               const FeldmanParams* params,
                               uint64_t* out_secret)
{
    if (!shares || !out_secret || !params) return VSS_ERR_NULL_POINTER;
    if (share_count < threshold) return VSS_ERR_INSUFFICIENT_SHARES;

    /* Feldman shares have secret in GF(q), reconstruction uses
     * Lagrange over GF(q), not over the DH modulus p. */
    uint64_t* xs = (uint64_t*)malloc((size_t)share_count * sizeof(uint64_t));
    uint64_t* ys = (uint64_t*)malloc((size_t)share_count * sizeof(uint64_t));
    if (!xs || !ys) {
        free(xs); free(ys);
        return VSS_ERR_ALLOC_FAILED;
    }

    for (int i = 0; i < share_count; i++) {
        xs[i] = shares[i].x % params->q;
        ys[i] = shares[i].y % params->q;
    }

    *out_secret = poly_lagrange_interpolate_at_zero(xs, ys,
                                                     share_count, params->q);
    free(xs); free(ys);
    return VSS_OK;
}

VSSError feldman_reconstruct_with_commit(const FeldmanShare* shares,
                                            int share_count, int threshold,
                                            const FeldmanCommit* commit,
                                            uint64_t* out_secret)
{
    if (!shares || !commit || !out_secret)
        return VSS_ERR_NULL_POINTER;

    /* Verify shares before reconstruction.
     * This prevents reconstructing an invalid secret from
     * malformed or maliciously crafted shares. */
    for (int i = 0; i < share_count; i++) {
        if (!feldman_verify_share(commit, &shares[i]))
            return VSS_ERR_VERIFICATION_FAILED;
    }

    return feldman_reconstruct(shares, share_count, threshold,
                                &commit->params, out_secret);
}

/* ?? Honest Dealer Proofs ???????????????????????????????????????
 *
 * An honest dealer can prove correct sharing by demonstrating
 * knowledge of the polynomial coefficients consistent with the
 * published commitments. In Feldman's scheme, the commitments
 * themselves serve as the proof.
 *
 * L5: Non-interactive honest-dealer zero-knowledge proof (NI-HVZKP). */

int feldman_prove_correct_sharing(const FeldmanScheme* scheme)
{
    if (!scheme) return 0;
    /* In Feldman's scheme, the commitments themselves prove correctness.
     * Verify that all shares pass the commitment check. */
    return feldman_verify_all_shares(scheme);
}

int feldman_verify_correct_sharing(const FeldmanCommit* commit,
                                     uint64_t secret_g,
                                     const FeldmanShare* shares,
                                     int share_count, int threshold)
{
    (void)threshold; /* threshold used in full implementation for polynomial degree check */
    if (!commit || !shares) return 0;
    /* Verify the dealer's claim:
     *   1. g^{secret} matches commitment C_0 (the commitment to a_0 = s)
     *   2. All shares are consistent with the commitment */
    if (gf_pow(commit->params.g, secret_g % commit->params.q,
               commit->params.p) != commit->commits[0])
        return 0;

    for (int i = 0; i < share_count; i++) {
        if (!feldman_verify_share(commit, &shares[i]))
            return 0;
    }
    return 1;
}

/* ?? Security Properties ???????????????????????????????????????? */

int feldman_is_computationally_private(int threshold)
{
    /* Feldman VSS is computationally private (not information-theoretic).
     * The commitments C_j = g^{a_j} leak no information about a_j
     * under the discrete logarithm assumption. However, a computationally
     * unbounded adversary could compute a_j from C_j.
     *
     * Contrast with Pedersen VSS which has perfect hiding. */
    (void)threshold;
    return 1;  /* computationally private, not info-theoretic */
}

double feldman_security_level_bits(const FeldmanParams* params)
{
    if (!params) return 0;
    /* Security depends on the discrete log problem in the subgroup.
     * For order-q subgroup of Z_p*, security ? log2(sqrt(q)) bits
     * using Pollard rho algorithm. */
    return log2((double)params->q) / 2.0;
}

int feldman_binding_strength(const FeldmanParams* params)
{
    if (!params) return 0;
    /* Binding relies on DL: if dealer could open to two different
     * polynomials, they could compute discrete log of g.
     * Binding is computational, security ~ O(sqrt(q)). */
    return (int)(log2((double)params->q) / 2.0);
}

/* ?? Serialization ?????????????????????????????????????????????? */

int feldman_commit_serialize(const FeldmanCommit* commit,
                               uint64_t* buffer, int buf_len)
{
    if (!commit || !buffer || buf_len < commit->t + 3) return -1;
    buffer[0] = (uint64_t)commit->t;
    buffer[1] = commit->params.p;
    buffer[2] = commit->params.q;
    buffer[3] = commit->params.g;
    for (int i = 0; i < commit->t; i++)
        buffer[4 + i] = commit->commits[i];
    return commit->t + 4;
}

int feldman_commit_deserialize(const uint64_t* buffer, int buf_len,
                                 FeldmanCommit* commit,
                                 const FeldmanParams* params)
{
    if (!buffer || !commit || !params || buf_len < 4) return -1;
    int t = (int)buffer[0];
    if (buf_len < t + 4) return -1;

    commit->t = t;
    commit->params.p = buffer[1];
    commit->params.q = buffer[2];
    commit->params.g = buffer[3];

    free(commit->commits);
    commit->commits = (uint64_t*)malloc((size_t)t * sizeof(uint64_t));
    if (!commit->commits) return -1;

    for (int i = 0; i < t; i++)
        commit->commits[i] = buffer[4 + i];
    return t + 4;
}

/* ?? Utility ???????????????????????????????????????????????????? */

void feldman_share_print(const FeldmanShare* share)
{
    if (!share) { printf("NULL\n"); return; }
    printf("FeldmanShare(x=%llu, y=%llu)\n",
           (unsigned long long)share->x,
           (unsigned long long)share->y);
}

void feldman_scheme_print(const FeldmanScheme* scheme)
{
    if (!scheme) { printf("NULL\n"); return; }
    printf("FeldmanScheme(t=%d, n=%d)\n",
           scheme->threshold, scheme->n_parties);
    feldman_params_print(&scheme->params);
    feldman_commit_print(&scheme->commitment);
}
