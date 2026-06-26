/*
 * millionaire_example.c - Yao's Millionaire Problem Demo
 *
 * Demonstrates Yao's garbled circuit protocol for the classic
 * "Millionaire's Problem": two parties want to determine who
 * is richer WITHOUT revealing their actual wealth.
 *
 * Alice and Bob each have a 4-bit private number.
 * The garbled circuit computes: Alice > Bob ?
 * Only the result is revealed; neither party learns the other's number.
 *
 * References: Yao (FOCS 1982), Lindell-Pinkas (2009)
 * Courses: Stanford CS355, MIT 6.875, Berkeley CS276
 */

#include "garbled_circuit.h"
#include "boolean_circuit.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    printf("=== Yao's Millionaire Problem ===\n\n");

    /* Build comparator circuit: 4-bit inputs a,b, output a > b */
    int n_bits = 4;
    BooleanCircuit cmp = bc_create_millionaire(n_bits);
    printf("Circuit: %d inputs, %d gates, %d wires\n",
           cmp.num_inputs, cmp.num_gates, cmp.num_wires);

    /* Alice's wealth: 10 (binary 1010, MSB first) */
    /* Bob's wealth:   5  (binary 0101) */
    int alice_wealth = 10;
    int bob_wealth = 5;
    printf("\nAlice's wealth: %d  (binary ", alice_wealth);
    for (int i = n_bits - 1; i >= 0; i--)
        printf("%d", (alice_wealth >> i) & 1);
    printf(")\n");
    printf("Bob's wealth:   %d  (binary ", bob_wealth);
    for (int i = n_bits - 1; i >= 0; i--)
        printf("%d", (bob_wealth >> i) & 1);
    printf(")\n\n");

    /* Convert to boolean input arrays (MSB first) */
    int alice_vals[4], bob_vals[4];
    for (int i = 0; i < n_bits; i++) {
        alice_vals[i] = (alice_wealth >> (n_bits - 1 - i)) & 1;
        bob_vals[i]   = (bob_wealth >> (n_bits - 1 - i)) & 1;
    }

    /* Wire mapping: comparator assigns wires 0..3 to Alice, 4..7 to Bob */
    int garbler_wires[] = {0, 1, 2, 3};
    int eval_wires[]    = {4, 5, 6, 7};

    printf("--- Direct Evaluation (no privacy) ---\n");
    int all_inputs[8];
    memcpy(all_inputs, alice_vals, 4 * sizeof(int));
    memcpy(all_inputs + 4, bob_vals, 4 * sizeof(int));
    int direct_out[1];
    bc_evaluate(&cmp, all_inputs, direct_out);
    printf("Alice > Bob ? %s\n\n", direct_out[0] ? "YES" : "NO");

    /* Run secure protocol in different modes */
    GarbleMode modes[] = {GARBLE_CLASSIC, GARBLE_PNP};
    const char* mode_names[] = {"Classic (Yao 1986)", "Point-and-Permute (BMR 1990)"};

    printf("--- Secure Protocol Results ---\n");
    for (int m = 0; m < 2; m++) {
        GCResult res = gc_run_protocol(&cmp,
            garbler_wires, alice_vals, 4,
            eval_wires, bob_vals, 4, modes[m]);

        printf("  %-35s: success=%d, Alice > Bob? %s\n",
               mode_names[m], res.success,
               res.output_values && res.output_values[0] ? "YES" : "NO");

        if (res.output_values) free(res.output_values);
    }

    printf("\n=== Done. Only the comparison result was revealed. ===\n");
    printf("Alice learned nothing about Bob's wealth.\n");
    printf("Bob learned nothing about Alice's wealth.\n");

    return 0;
}