/**
 * @example example_secure_sum.c
 * @brief End-to-end example: Secure sum computation using BGW protocol.
 *
 * Scenario: 5 parties (n=5) with t=2 corrruptions. Each party holds
 * a private integer. They want to compute the sum without revealing
 * any individual value. Uses BGW honest-majority protocol.
 *
 * This demonstrates: L6 canonical problem (secure aggregation) using
 * the BGW arithmetic circuit evaluation with free additions.
 *
 * Knowledge point: Secure sum is the simplest MPC application —
 * addition is FREE in BGW (linearity of Shamir sharing), so the
 * entire computation requires zero communication for the sum itself.
 * Communication is only needed for input sharing and output reveal.
 *
 * Course mapping: Stanford CS355 (secure multi-party computation),
 * Berkeley CS294 (privacy-preserving computation)
 */

#include "honest_majority.h"
#include <stdio.h>
#include <assert.h>

int main(void) {
    printf("=== Secure Sum via BGW (Honest Majority) ===\n\n");

    /* 5 parties, 2 corruptions tolerated */
    mpc_instance_t inst;
    mpc_instance_init(&inst, 5, 2, MPC_SECURITY_SEMI_HONEST,
                      MPC_CORRUPTION_STATIC, MPC_SYNC_FULLY_SYNC, true);
    mpcf_set_small_prime(&inst.field_prime, 1009);

    bgw_protocol_t proto;
    assert(bgw_init(&proto, &inst));
    printf("Parties: %u, Threshold: t=%u (< n/2=%u), Honest Majority\n",
           inst.num_parties, inst.threshold, inst.num_parties / 2);

    /* Each party's private input */
    uint64_t inputs[5] = {42, 17, 89, 3, 56};
    uint64_t expected_sum = 42 + 17 + 89 + 3 + 56; /* = 207 */

    printf("Inputs: ");
    for (int i = 0; i < 5; i++) printf("%llu ", (unsigned long long)inputs[i]);
    printf("\nExpected sum: %llu\n\n", (unsigned long long)expected_sum);

    /* Each party shares its input */
    for (int i = 0; i < 5; i++) {
        mpc_field_element_t val;
        mpcf_from_uint64(&val, inputs[i], &inst.field_prime);
        assert(bgw_input_share(&proto, i, &val, i, 100 * i));
        printf("Party %d shared: %llu\n", i, (unsigned long long)inputs[i]);
    }

    /* Compute sum: [4] = [0] + [1], [5] = [4] + [2], [6] = [5] + [3], needed steps
     * Simpler: chain additions through successive wires */
    uint32_t prev = 0;
    for (int i = 1; i < 5; i++) {
        uint32_t out_wire = 4 + i;  /* wires 5, 6, 7, 8 */
        assert(bgw_add(&proto, out_wire, prev, i));
        printf("  [wire%d] = [wire%d] + [wire%d]  (local, FREE)\n",
               out_wire, prev, i);
        prev = out_wire;
    }

    /* Reveal sum */
    mpc_field_element_t result;
    assert(bgw_output_reveal(&proto, prev, &result));
    printf("\nReconstructed sum: %llu\n",
           (unsigned long long)result.limbs[0]);
    assert(result.limbs[0] == expected_sum);

    printf("\nSUCCESS: Secure sum computed correctly!\n");
    printf("Key insight: All additions were FREE (no communication),\n");
    printf("thanks to the linear homomorphism of Shamir sharing.\n");

    return 0;
}
