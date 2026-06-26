/*
 * example_feldman_pedersen.c ? Feldman vs Pedersen VSS Comparison
 *
 * Demonstrates the key differences:
 *   - Feldman: Computationally private, more efficient (1 share value)
 *   - Pedersen: Perfectly private, requires 2 share values
 *
 * Shows: Setup, distribute, verify, reconstruct for both schemes.
 *
 * Knowledge: L2 Computational vs Information-theoretic privacy
 *   L4 Feldman correctness, Pedersen perfect hiding proof
 * Courses: MIT 6.876, Stanford CS355
 */

#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include "feldman.h"
#include "pedersen.h"
#include "finite_field.h"

int main(void)
{
    printf("????????????????????????????????????????????????????????\n");
    printf("?  Feldman vs Pedersen VSS ? Side-by-Side Comparison  ?\n");
    printf("????????????????????????????????????????????????????????\n\n");

    uint64_t secret = 7;
    int t = 2, n = 5;

    /* ??????????????????????????????????????????????????????????
     * FELDMAN VSS (1987)
     * Computational privacy under DL assumption.
     * ?????????????????????????????????????????????????????????? */
    printf("??? FELDMAN VSS ???\n");
    printf("Privacy: COMPUTATIONAL (reduces to Discrete Log)\n\n");

    FeldmanParams fparams = feldman_params_default_example();
    printf("Parameters: p=%llu, q=%llu, g=%llu\n",
           (unsigned long long)fparams.p,
           (unsigned long long)fparams.q,
           (unsigned long long)fparams.g);

    FeldmanScheme* feldman = feldman_create(t, n, &fparams);
    assert(feldman != NULL);

    printf("Dealer shares secret = %llu...\n", (unsigned long long)secret);
    feldman_distribute(feldman, secret);

    printf("Commitments (C_j = g^{a_j}):\n");
    feldman_commit_print(&feldman->commitment);

    printf("\nShares:\n");
    for (int i = 1; i <= n; i++) {
        FeldmanShare share;
        feldman_get_share(feldman, i, &share);
        int valid = feldman_verify_share(&feldman->commitment, &share);
        printf("  P%d: x=%llu, y=%llu  [verify: %s]\n",
               i, (unsigned long long)share.x,
               (unsigned long long)share.y,
               valid ? "PASS" : "FAIL");
    }

    printf("\nReconstructing with %d shares...\n", t);
    FeldmanShare frec[2];
    feldman_get_share(feldman, 1, &frec[0]);
    feldman_get_share(feldman, 3, &frec[1]);
    uint64_t frecovered;
    feldman_reconstruct(frec, 2, t, &fparams, &frecovered);
    printf("Recovered: %llu (match: %s)\n\n",
           (unsigned long long)frecovered,
           frecovered == secret ? "YES" : "NO");

    double fsec = feldman_security_level_bits(&fparams);
    printf("Security level: ~%.1f bits\n", fsec);

    feldman_free(feldman);

    /* ??????????????????????????????????????????????????????????
     * PEDERSEN VSS (1991)
     * Perfect (information-theoretic) privacy.
     * ?????????????????????????????????????????????????????????? */
    printf("\n??? PEDERSEN VSS ???\n");
    printf("Privacy: PERFECT (information-theoretic)\n\n");

    PedersenParams pparams = pedersen_params_default_example();
    printf("Parameters: p=%llu, q=%llu, g=%llu, h=%llu\n",
           (unsigned long long)pparams.p,
           (unsigned long long)pparams.q,
           (unsigned long long)pparams.g,
           (unsigned long long)pparams.h);

    PedersenScheme* pedersen = pedersen_create(t, n, &pparams);
    assert(pedersen != NULL);

    printf("Dealer shares secret = %llu (with randomness polynomial)...\n",
           (unsigned long long)secret);
    pedersen_distribute(pedersen, secret);

    printf("Commitments (C_j = g^{a_j} * h^{b_j}):\n");
    pedersen_commit_print(&pedersen->commitment);

    printf("\nShares (each has TWO values: s_i for secret, r_i for randomness):\n");
    for (int i = 1; i <= n; i++) {
        PedersenShare share;
        pedersen_get_share(pedersen, i, &share);
        int valid = pedersen_verify_share(&pedersen->commitment,
                                            &share, &pparams);
        printf("  P%d: x=%llu, s=%llu, r=%llu  [verify: %s]\n",
               i, (unsigned long long)share.x,
               (unsigned long long)share.s_i,
               (unsigned long long)share.r_i,
               valid ? "PASS" : "FAIL");
    }

    printf("\nReconstructing with %d shares...\n", t);
    PedersenShare prec[2];
    pedersen_get_share(pedersen, 1, &prec[0]);
    pedersen_get_share(pedersen, 2, &prec[1]);
    uint64_t precovered;
    pedersen_reconstruct(prec, 2, t, &pparams, &precovered);
    printf("Recovered: %llu (match: %s)\n\n",
           (unsigned long long)precovered,
           precovered == secret ? "YES" : "NO");

    /* Comparison summary */
    printf("??? COMPARISON SUMMARY ???\n");
    printf("Feldman:  share size = 1 value, privacy = computational\n");
    printf("Pedersen: share size = 2 values, privacy = PERFECT\n");
    printf("Both:     binding = computational (under DL)\n");
    printf("          verification = public (anyone can verify)\n");
    printf("Choose Feldman for efficiency, Pedersen for long-term secrecy.\n");

    /* Perfect hiding test */
    printf("\nPerfect hiding proof: ");
    printf("%s\n",
           pedersen_is_perfectly_hiding(&pparams) ?
           "Pedersen IS perfectly hiding" :
           "ERROR: should be perfectly hiding");

    pedersen_free(pedersen);

    printf("\n? Feldman vs Pedersen comparison complete.\n");
    return 0;
}
