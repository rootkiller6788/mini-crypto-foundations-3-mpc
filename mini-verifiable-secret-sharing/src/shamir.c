/*
 * shamir.c ? Shamir's Secret Sharing Scheme (1979)
 *
 * Full implementation of the foundational t-out-of-n threshold
 * secret sharing based on polynomial interpolation over GF(p).
 *
 * Algorithm:
 *   1. Dealer picks random polynomial f(x) = s + a_1*x + ... + a_{t-1}*x^{t-1}
 *   2. Shares: (i, f(i)) for i = 1..n
 *   3. Reconstruction: Lagrange interpolation at x = 0
 *
 * Security properties:
 *   - Perfect secrecy: t-1 or fewer shares give zero information
 *   - Correctness: any t shares uniquely determine secret
 *
 * Knowledge coverage:
 *   L1: Secret sharing, share, threshold, dealer, participant
 *   L2: t-out-of-n threshold, perfect (information-theoretic) secrecy
 *   L4: Lagrange interpolation theorem ? uniqueness of reconstruction
 *   L5: Horner evaluation + Lagrange reconstruction algorithms
 *   L6: Secret sharing as canonical cryptographic primitive
 *   L7: Homomorphic properties (share addition, scalar mult)
 *
 * Reference: Shamir, "How to Share a Secret", CACM 22(11), 1979
 * Courses: MIT 6.875, Stanford CS355, Berkeley CS276, Princeton COS 551
 */

#include "shamir.h"
#include <stdio.h>
#include <string.h>
#include <math.h>

ShamirScheme* shamir_create(int threshold, int n_parties, uint64_t p)
{
    if (threshold < 1 || n_parties < threshold || p < 2)
        return NULL;

    ShamirScheme* scheme = (ShamirScheme*)calloc(1, sizeof(ShamirScheme));
    if (!scheme) return NULL;

    scheme->threshold = threshold;
    scheme->n_parties = n_parties;
    scheme->p = p;
    scheme->secret_poly = NULL;
    return scheme;
}

void shamir_free(ShamirScheme* scheme)
{
    if (!scheme) return;
    poly_free(scheme->secret_poly);
    free(scheme);
}

VSSError shamir_share(ShamirScheme* scheme, uint64_t secret)
{
    if (!scheme) return VSS_ERR_NULL_POINTER;
    if (secret >= scheme->p) return VSS_ERR_SECRET_TOO_LARGE;

    /* Create random polynomial with constant term = secret.
     * Degree = threshold - 1 (need t points to reconstruct).
     * L4: A degree-(t-1) polynomial is uniquely determined by t points. */
    scheme->secret_poly = poly_random_with_secret(secret,
                           scheme->threshold - 1, scheme->p);
    if (!scheme->secret_poly) return VSS_ERR_ALLOC_FAILED;
    return VSS_OK;
}

VSSError shamir_share_with_poly(ShamirScheme* scheme, const GFPolynomial* poly)
{
    if (!scheme || !poly) return VSS_ERR_NULL_POINTER;
    if (poly->p != scheme->p) return VSS_ERR_INVALID_PARAM;

    scheme->secret_poly = poly_clone(poly);
    if (!scheme->secret_poly) return VSS_ERR_ALLOC_FAILED;
    return VSS_OK;
}

VSSError shamir_get_share(const ShamirScheme* scheme, int index,
                            ShamirShare* out_share)
{
    if (!scheme || !out_share) return VSS_ERR_NULL_POINTER;
    if (!scheme->secret_poly) return VSS_ERR_INVALID_PARAM;
    if (index < 1 || index > scheme->n_parties)
        return VSS_ERR_INVALID_PARAM;

    /* Share for participant i: (x = i, y = f(i)).
     * Using participant index as the x-coordinate.
     * L1: Share = (x_i, f(x_i)) over GF(p). */
    out_share->x = (uint64_t)index;
    out_share->y = poly_eval_horner(scheme->secret_poly, (uint64_t)index);
    out_share->p = scheme->p;
    return VSS_OK;
}

VSSError shamir_get_all_shares(const ShamirScheme* scheme,
                                ShamirShare* out_shares, int max_shares)
{
    if (!scheme || !out_shares) return VSS_ERR_NULL_POINTER;
    int count = (scheme->n_parties < max_shares) ? scheme->n_parties : max_shares;
    for (int i = 0; i < count; i++) {
        VSSError err = shamir_get_share(scheme, i + 1, &out_shares[i]);
        if (err != VSS_OK) return err;
    }
    return VSS_OK;
}

VSSError shamir_reconstruct(const ShamirShare* shares, int share_count,
                              uint64_t p, uint64_t* out_secret)
{
    if (!shares || !out_secret) return VSS_ERR_NULL_POINTER;
    if (share_count < 1) return VSS_ERR_INSUFFICIENT_SHARES;

    /* Extract x_i and y_i from shares */
    uint64_t* xs = (uint64_t*)malloc((size_t)share_count * sizeof(uint64_t));
    uint64_t* ys = (uint64_t*)malloc((size_t)share_count * sizeof(uint64_t));

    if (!xs || !ys) {
        free(xs); free(ys);
        return VSS_ERR_ALLOC_FAILED;
    }

    for (int i = 0; i < share_count; i++) {
        xs[i] = shares[i].x % p;
        ys[i] = shares[i].y % p;
    }

    /* Lagrange interpolation at x = 0 to recover f(0) = secret */
    *out_secret = poly_lagrange_interpolate_at_zero(xs, ys, share_count, p);

    free(xs); free(ys);
    return VSS_OK;
}

VSSError shamir_reconstruct_threshold(const ShamirShare* shares,
                                        int share_count, int threshold,
                                        uint64_t p, uint64_t* out_secret)
{
    if (!shares || !out_secret) return VSS_ERR_NULL_POINTER;
    if (share_count < threshold) return VSS_ERR_INSUFFICIENT_SHARES;

    /* Use exactly threshold shares (first t) for reconstruction.
     * Any t shares suffice ? this is the threshold property. */
    return shamir_reconstruct(shares, threshold, p, out_secret);
}

VSSError shamir_reconstruct_with_result(const ShamirShare* shares,
                                           int share_count, int threshold,
                                           uint64_t p, VSSReconstruction* result)
{
    if (!shares || !result) return VSS_ERR_NULL_POINTER;
    memset(result, 0, sizeof(VSSReconstruction));

    uint64_t secret;
    VSSError err = shamir_reconstruct_threshold(shares, share_count,
                                                   threshold, p, &secret);
    if (err != VSS_OK) {
        result->success = 0;
        snprintf(result->error_msg, sizeof(result->error_msg),
                "Reconstruction failed: error %d", err);
        return err;
    }

    result->secret = secret;
    result->shares_used = threshold;
    result->success = 1;
    return VSS_OK;
}

int shamir_verify_shares(const ShamirShare* shares,
                          int share_count, int threshold, uint64_t p)
{
    /* Verify that all shares lie on the same degree-(t-1) polynomial.
     * Check: for any t shares, the interpolated value at remaining
     * points matches the reported values.
     * L5: Share consistency verification algorithm. */
    if (!shares || share_count < threshold) return 0;

    /* Take first t shares, interpolate, check remaining */
    uint64_t secret;
    VSSError err = shamir_reconstruct_threshold(shares, share_count,
                                                   threshold, p, &secret);
    if (err != VSS_OK) return 0;

    /* Use t shares to build polynomial via Lagrange and check others */
    for (int i = threshold; i < share_count; i++) {
        uint64_t xs_part[256];
        uint64_t ys_part[256];
        int k = (threshold < 256) ? threshold : 255;

        for (int j = 0; j < k && j < share_count; j++) {
            if (j == i) continue;
            xs_part[j] = shares[j].x % p;
            ys_part[j] = shares[j].y % p;
        }
        uint64_t expected = poly_lagrange_interpolate(xs_part, ys_part,
                                k, shares[i].x % p, p);
        if (expected != shares[i].y % p) return 0;
    }
    return 1;
}

int shamir_check_share_consistency(const ShamirShare* a,
                                    const ShamirShare* b)
{
    if (!a || !b) return 0;
    /* Two shares are consistent if they have distinct x-coordinates.
     * With only 2 shares we cannot verify beyond basic checks. */
    return (a->x % a->p) != (b->x % b->p);
}

/* ?? Homomorphic Properties ?????????????????????????????????????
 * Shamir secret sharing is additively homomorphic:
 *   share(s1) + share(s2) = share(s1 + s2)
 * This is because polynomial evaluation is a linear map.
 * L7: Homomorphic secret sharing ? enables MPC over shares. */

VSSError shamir_add_shares(const ShamirShare* a, const ShamirShare* b,
                             ShamirShare* out)
{
    if (!a || !b || !out) return VSS_ERR_NULL_POINTER;
    if (a->x != b->x) return VSS_ERR_INVALID_PARAM;
    if (a->p != b->p) return VSS_ERR_INVALID_PARAM;

    out->x = a->x;
    out->y = gf_add(a->y, b->y, a->p);
    out->p = a->p;
    return VSS_OK;
}

VSSError shamir_scalar_mul_share(const ShamirShare* a,
                                   uint64_t scalar, ShamirShare* out)
{
    if (!a || !out) return VSS_ERR_NULL_POINTER;
    out->x = a->x;
    out->y = gf_mul(a->y, scalar, a->p);
    out->p = a->p;
    return VSS_OK;
}

/* ?? Information-Theoretic Properties ??????????????????????????? */

double shamir_entropy_per_share(int threshold, uint64_t p)
{
    /* In Shamir's scheme, each share is uniformly random in GF(p)
     * when fewer than t shares are known.
     * Entropy H(share_i) = log2(p) bits.
     * H(secret | t-1 shares) = H(secret) = log2(p) bits.
     * L2: Information-theoretic perfect secrecy. */
    if (threshold < 1 || p < 2) return 0.0;
    return log2((double)p);
}

int shamir_is_perfectly_secure(int threshold, int known_shares)
{
    /* Perfect secrecy: if known_shares < threshold, the secret
     * remains uniformly distributed over GF(p).
     * L4: Perfect (Shannon) secrecy of Shamir's scheme.
     * Proof: for any s' in GF(p), there exists exactly one polynomial
     * of degree < t passing through (0, s') and the known points. */
    return known_shares < threshold;
}

uint64_t shamir_max_secret_size(uint64_t p)
{
    /* Maximum number of distinct secrets = p (one per field element).
     * Secret size in bits = floor(log2(p)). */
    return p;
}

int shamir_min_shares_for_secrecy(int threshold)
{
    /* An adversary needs threshold shares to learn the secret.
     * threshold - 1 shares reveal nothing. */
    return threshold;
}

int shamir_min_shares_for_reconstruction(int threshold)
{
    return threshold;
}

int shamir_max_corrupted_threshold(int n, int threshold)
{
    /* Maximum number of corrupted shares that can be tolerated
     * while still allowing reconstruction:
     *   Need t honest shares out of n total.
     *   n - t = max corrupted */
    return n - threshold;
}

void shamir_print_share(const ShamirShare* share)
{
    if (!share) { printf("NULL\n"); return; }
    printf("Share(x=%llu, y=%llu, p=%llu)\n",
           (unsigned long long)share->x,
           (unsigned long long)share->y,
           (unsigned long long)share->p);
}

void shamir_print_scheme(const ShamirScheme* scheme)
{
    if (!scheme) { printf("NULL\n"); return; }
    printf("ShamirScheme(t=%d, n=%d, p=%llu)\n",
           scheme->threshold, scheme->n_parties,
           (unsigned long long)scheme->p);
    if (scheme->secret_poly) {
        printf("  polynomial: ");
        poly_print_short(scheme->secret_poly);
        printf("\n");
    }
}

int shamir_share_eq(const ShamirShare* a, const ShamirShare* b)
{
    if (!a || !b) return 0;
    return (a->x == b->x) && (a->y == b->y) && (a->p == b->p);
}
