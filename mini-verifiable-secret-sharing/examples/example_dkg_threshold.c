/*
 * example_dkg_threshold.c ? DKG + Threshold Signatures Demo
 *
 * Demonstrates Distributed Key Generation (DKG) combined with
 * threshold signatures: n parties jointly generate a key pair,
 * then t parties collaboratively sign a message.
 *
 * Knowledge: L7 DKG (foundational MPC primitive)
 *   L7 Threshold signatures (application of VSS + DKG)
 *   L5 Joint Feldman DKG, Lagrange-based signature combination
 *
 * Reference: Gennaro et al. (1999)
 * Courses: MIT 6.876, Stanford CS355
 */

#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include "vss_advanced.h"
#include "feldman.h"
#include "finite_field.h"

int main(void)
{
    printf("????????????????????????????????????????????????????????\n");
    printf("?  DKG + Threshold Signatures ? Full Workflow        ?\n");
    printf("????????????????????????????????????????????????????????\n\n");

    int t = 3, n = 5;

    printf("Configuration: %d-of-%d threshold\n", t, n);
    printf("Goal: %d parties can jointly sign without\n", t);
    printf("      any party knowing the full private key.\n\n");

    /* ?? Setup DKG parameters ?? */
    FeldmanParams params = feldman_params_default_example();
    feldman_params_print(&params);

    /* Each party has their own random secret contribution */
    uint64_t participant_secrets[] = {3, 7, 2, 9, 5};

    printf("\n=== Phase 1: Distributed Key Generation ===\n");
    printf("Each party contributes a random secret s_i:\n");
    for (int i = 0; i < n; i++) {
        printf("  Party %d: s_%d = %llu\n", i + 1, i + 1,
               (unsigned long long)participant_secrets[i]);
    }

    DKGResult dkg;
    VSSError err = dkg_joint_feldman(t, n, &params,
                                       participant_secrets, &dkg);
    assert(err == VSS_OK);

    printf("\nDKG Result:\n");
    dkg_result_print(&dkg);

    printf("Joint public key: PK = g^{sum(s_i)} mod p\n");
    printf("  PK = %llu\n", (unsigned long long)dkg.public_key);

    printf("\nEach party's private share (partial key):\n");
    for (int i = 0; i < n; i++) {
        printf("  Party %d: sk_%d = %llu\n", i + 1, i + 1,
               (unsigned long long)dkg.private_shares[i]);
    }

    /* ?? Phase 2: Threshold Signing ?? */
    printf("\n=== Phase 2: Threshold Signing ===\n");
    uint64_t message_hash = 42;  /* Hash of message to sign */
    printf("Message hash to sign: %llu\n",
           (unsigned long long)message_hash);

    /* Each of t parties produces a partial signature:
     *   sigma_i = sk_i * H(m)
     * using their private share of the key. */
    printf("\nPartial signatures (sigma_i = sk_i * H(m)):\n");
    uint64_t partial_sigs[5];
    for (int i = 0; i < 3; i++) {
        partial_sigs[i] = gf_mul(dkg.private_shares[i],
                                  message_hash, params.q);
        printf("  Party %d: sigma_%d = %llu\n", i + 1, i + 1,
               (unsigned long long)partial_sigs[i]);
    }

    /* Combine partial signatures via Lagrange interpolation */
    ThresholdSignature combined_sig;
    err = threshold_sign(partial_sigs, 3, t, message_hash,
                          &dkg, &combined_sig);
    assert(err == VSS_OK);

    printf("\nCombined threshold signature:\n");
    printf("  r (message_hash) = %llu\n",
           (unsigned long long)combined_sig.signature_r);
    printf("  s (combined)      = %llu\n",
           (unsigned long long)combined_sig.signature_s);
    printf("  Threshold: %d of %d signers\n",
           combined_sig.threshold, combined_sig.num_signers);

    /* ?? Phase 3: Verification ?? */
    printf("\n=== Phase 3: Signature Verification ===\n");
    int verified = threshold_verify(&combined_sig, message_hash);
    printf("Verification: %s\n", verified ? "PASS ?" : "FAIL ?");

    /* Verify against joint public key:
     *   g^{sigma} ? PK^{H(m)} (mod p)  */
    {
        uint64_t lhs = gf_pow(params.g, combined_sig.signature_s, params.p);
        uint64_t rhs = gf_pow(dkg.public_key, message_hash % params.q,
                              params.p);
        printf("  g^s mod p = %llu\n", (unsigned long long)lhs);
        printf("  PK^H(m) mod p = %llu\n", (unsigned long long)rhs);
        printf("  Match: %s\n", lhs == rhs ? "YES ?" : "NO ?");
    }

    /* ?? Cleanup ?? */
    dkg_result_free(&dkg);

    printf("\n? DKG + Threshold Signature demo complete.\n");
    printf("Key insight: The private key was NEVER reconstructed ?\n");
    printf("only %d partial signatures were combined to produce\n", t);
    printf("a valid signature under the joint public key.\n");
    return 0;
}
