/**
 * @example example_threshold_sig.c
 * @brief End-to-end example: Threshold signatures for a distributed PKI.
 *
 * Scenario: A certificate authority (CA) is run by 5 independent
 * entities (n=5, t=2). No single entity can sign certificates —
 * at least 3 must cooperate. This prevents single-point compromise.
 *
 * Uses DKG for joint key generation + threshold Schnorr-style signing.
 *
 * Knowledge point: Threshold cryptography is the L7 application of MPC.
 * Applications include:
 *   - Distributed CAs (avoid single-point compromise)
 *   - Blockchain validator committees (threshold BLS signatures)
 *   - DNSSEC root key management
 *   - Hardware Security Module (HSM) clusters
 *
 * Course mapping: Princeton COS 551 (advanced complexity, crypto applications),
 * Stanford CS355 (secure multi-party computation)
 */

#include "threshold.h"
#include <stdio.h>
#include <assert.h>

int main(void) {
    printf("=== Threshold Signature for Distributed PKI ===\n\n");

    /* 5 entities forming a CA, threshold t=2 (need 3 to sign) */
    mpc_instance_t inst;
    mpc_instance_init(&inst, 5, 2, MPC_SECURITY_SEMI_HONEST,
                      MPC_CORRUPTION_STATIC, MPC_SYNC_FULLY_SYNC, true);
    mpcf_set_small_prime(&inst.field_prime, 1009);

    printf("CA Members:       5 entities\n");
    printf("Signing Threshold: t=2 (need 3 of 5 to sign)\n");
    printf("Security Model:   Honest majority (3 > 5/2)\n\n");

    /* Step 1: Distributed Key Generation */
    printf("--- Step 1: Distributed Key Generation ---\n");
    dkg_instance_t dkg;
    assert(dkg_init(&dkg, &inst));
    assert(dkg_generate(&dkg, 12345));
    printf("DKG complete. Joint public key generated.\n");
    printf("No single entity knows the full private key.\n\n");

    /* Step 2: Three entities cooperate to sign a certificate */
    printf("--- Step 2: Signing a Certificate ---\n");

    threshold_sig_t tsig;
    assert(thresh_sig_init(&tsig, &dkg));

    /* Certificate hash (simulated) */
    mpc_field_element_t cert_hash;
    mpcf_from_uint64(&cert_hash, 0xCAFE, &inst.field_prime);
    printf("Certificate hash: 0xCAFE\n\n");

    /* Entities 0, 1, 2 generate signature shares */
    printf("Entities providing signature shares:\n");
    mpc_field_element_t sig_shares[3], xs[3];
    for (int i = 0; i < 3; i++) {
        assert(thresh_sig_generate_share(&tsig, &cert_hash, i,
                                          &sig_shares[i], &inst.field_prime));
        mpcf_from_uint64(&xs[i], i + 1, &inst.field_prime);
        printf("  Entity %d: share generated\n", i);
    }

    /* Step 3: Combine shares into full signature */
    printf("\n--- Step 3: Signature Combination ---\n");
    mpc_field_element_t R, s;
    assert(thresh_sig_combine(&tsig, sig_shares, xs, 3,
                               &R, &s, &inst.field_prime));
    printf("Combined 3 shares into full threshold signature.\n\n");

    /* Step 4: Verify */
    printf("--- Step 4: Signature Verification ---\n");
    mpc_field_element_t pk;
    dkg_get_public_key(&dkg, &pk);
    bool valid = thresh_sig_verify(&R, &s, &cert_hash, &pk, &inst.field_prime);
    printf("Verification: %s\n", valid ? "VALID" : "INVALID");
    assert(valid);

    printf("\n=== Distributed PKI Threshold Signature Complete ===\n");
    printf("Key properties demonstrated:\n");
    printf("  - No single entity can sign alone (need t+1=3)\n");
    printf("  - Any 2 entities learn nothing about the private key\n");
    printf("  - Signature verification uses the joint public key\n");
    printf("  - Compromise of <=2 entities does not compromise the CA\n");

    return 0;
}
