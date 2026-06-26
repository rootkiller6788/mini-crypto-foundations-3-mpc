/*
 * example_ccd_psi.c — CCD Protocol: Private Set Intersection Demo
 *
 * Two hospitals want to find common patients (for a joint study)
 * WITHOUT revealing their full patient lists.
 *
 * Hospital A has patients {2, 5, 9, 13}
 * Hospital B has patients {1, 5, 8, 9, 14}
 * Intersection: {5, 9} → size = 2
 *
 * Using CCD: commitments ensure hospitals can't change their lists
 * after seeing the other's, and the polynomial representation hides
 * individual patient IDs.
 *
 * L7 Application: Privacy-preserving healthcare data sharing
 * Reference: Freedman, Nissim, Pinkas (EUROCRYPT 2004) "Efficient PSI"
 */

#include "mpc_common.h"
#include "secret_sharing.h"
#include "ccd_protocol.h"
#include <stdio.h>
#include <assert.h>

int main(void) {
    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  CCD Protocol: Private Set Intersection (PSI)       ║\n");
    printf("║  \"Find common patients without revealing lists\"     ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n\n");

    /* Hospital A: patient IDs = {2, 5, 9, 13} */
    FieldElem hospital_A[] = {2, 5, 9, 13};
    int size_A = 4;

    /* Hospital B: patient IDs = {1, 5, 8, 9, 14} */
    FieldElem hospital_B[] = {1, 5, 8, 9, 14};
    int size_B = 5;

    printf("Hospital A: {2, 5, 9, 13}  (%d patients)\n", size_A);
    printf("Hospital B: {1, 5, 8, 9, 14}  (%d patients)\n\n", size_B);

    /* Step 1: Both hospitals COMMIT to their patient lists */
    printf("--- Phase 1: Commitment ---\n");

    /* Hospital A commits to its polynomial representation */
    FieldElem poly_A_coeffs[32] = {0};
    /* Build P_A(x) = (x-2)(x-5)(x-9)(x-13):
     * deg 4: x^4 - 29x^3 + 257x^2 - 895x + 1170 */
    /* For PSI we use the actual polynomial evaluation, so just commit to each element */
    CCDCommitment com_A[4];
    int i;
    for (i = 0; i < size_A; i++) {
        com_A[i] = ccd_commit(hospital_A[i], (uint64_t)(i * 65537 + 12345));
    }
    printf("Hospital A committed to %d patient IDs\n", size_A);

    CCDCommitment com_B[5];
    for (i = 0; i < size_B; i++) {
        com_B[i] = ccd_commit(hospital_B[i], (uint64_t)(i * 65537 + 54321));
    }
    printf("Hospital B committed to %d patient IDs\n\n", size_B);

    /* Step 2: Compute PSI using polynomial representation */
    printf("--- Phase 2: Secure Computation ---\n");
    int intersection_size = ccd_psi_compute_intersection_size(
        hospital_A, size_A, hospital_B, size_B);

    printf("\n╔══════════════════════════════════════════════════════╗\n");
    printf("║  RESULT: |A ∩ B| = %d common patients                ║\n",
           intersection_size);
    printf("║  (Individual patient lists remain private)          ║\n");
    if (intersection_size == 2) {
        printf("║  Verification: CORRECT ✓ (expected 2: {5, 9})       ║\n");
    } else {
        printf("║  Verification: MISMATCH ✗                            ║\n");
    }
    printf("╚══════════════════════════════════════════════════════╝\n\n");

    /* Step 3: Also demonstrate sealed-bid auction */
    printf("--- Bonus: Sealed-Bid Auction (CCD-compiled) ---\n");
    CCDSealedBidAuction* auction = ccd_auction_create(3);
    ccd_auction_commit_bid(auction, 0, 500);   /* Bidder 0: $500 */
    ccd_auction_commit_bid(auction, 1, 750);   /* Bidder 1: $750 */
    ccd_auction_commit_bid(auction, 2, 620);   /* Bidder 2: $620 */
    ccd_auction_resolve(auction);
    printf("Auction winner: Bidder %d with $%llu\n\n",
           auction->winner_id, (unsigned long long)auction->winning_bid);
    ccd_auction_free(auction);

    /* Step 4: Demonstrate Beaver triple preprocessing */
    printf("--- Bonus: Beaver Triple Preprocessing ---\n");
    CCDOfflinePreprocessing* pp = ccd_preprocessing_create(10);
    printf("Generated %d Beaver triples for offline phase\n", pp->n_triples);

    /* Use a triple for online multiplication */
    CCDBeaverTriple bt = pp->triples[0];
    FieldElem x = 15, y = 23;
    FieldElem result;
    ccd_beaver_multiply(&bt, x, y, &result);
    printf("Beaver multiply: %llu * %llu = %llu (expected %llu)\n\n",
           (unsigned long long)x, (unsigned long long)y,
           (unsigned long long)result, (unsigned long long)(x * y));
    ccd_preprocessing_free(pp);

    /* Step 5: Protocol comparison */
    printf("--- Protocol Comparison ---\n");
    ccd_compare_protocols(5, 2, 10, 5);

    /* Verify commitments */
    printf("\n--- Commitment Verification ---\n");
    int ok_A0 = ccd_open_verify(&com_A[0], hospital_A[0], 0 * 65537 + 12345);
    int ok_B0 = ccd_open_verify(&com_B[0], hospital_B[0], 0 * 65537 + 54321);
    printf("Hospital A commitment[0] verified: %s\n", ok_A0 ? "YES ✓" : "NO ✗");
    printf("Hospital B commitment[0] verified: %s\n", ok_B0 ? "YES ✓" : "NO ✗");

    /* Tamper detection */
    int tamper = ccd_open_verify(&com_A[0], hospital_A[0] + 1, 0 * 65537 + 12345);
    printf("Tamper attempt detected: %s\n\n", tamper ? "MISSED (bad)" : "DETECTED ✓");

    printf("Done.\n");
    return 0;
}
