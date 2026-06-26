/*
 * example_bgw_auction.c — BGW Protocol: Secure Auction
 *
 * Three companies bid on a contract via arithmetic circuit.
 * The BGW protocol computes the average of privately held bids,
 * revealing only the mean — no individual bid is exposed.
 *
 * Demonstrates BGW's information-theoretic security (t < n/2).
 *
 * L7 Application: Privacy-preserving bidding
 * Reference: Bogetoft et al. (2009) "Secure Multiparty Computation Goes Live"
 */

#include "mpc_common.h"
#include "secret_sharing.h"
#include "bgw_protocol.h"
#include <stdio.h>
#include <assert.h>

int main(void) {
    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  BGW Protocol: Secure Multi-Party Auction Average    ║\n");
    printf("║  \"What is the average bid, without revealing bids?\"  ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n\n");

    /* Three companies with private bids */
    FieldElem bid_A = 150000;  /* Company A */
    FieldElem bid_B = 210000;  /* Company B */
    FieldElem bid_C = 180000;  /* Company C */

    printf("Companies' private bids:\n");
    printf("  Company A: $%llu\n", (unsigned long long)bid_A);
    printf("  Company B: $%llu\n", (unsigned long long)bid_B);
    printf("  Company C: $%llu\n", (unsigned long long)bid_C);

    FieldElem expected_avg = (bid_A + bid_B + bid_C) / 3;
    printf("  Expected average: $%llu\n\n", (unsigned long long)expected_avg);

    /* Build an arithmetic circuit for average of 3 inputs.
     * Circuit: (a + b + c) * inverse(3) mod p */
    int nw = 8, ng = 5;
    MPCCircuit* circuit = mpc_circuit_create(nw, ng, 3, 1);
    circuit->description = strdup("3-party average: (a+b+c)/3");

    /* Wire layout:
     * 0: a (input, owner 0)
     * 1: b (input, owner 1)
     * 2: c (input, owner 2)
     * 3: a+b (ADD gate)
     * 4: (a+b)+c (ADD gate)
     * 5: ((a+b)+c)/3 (SCALAR gate)
     * 6: output
     */
    circuit->wires[0].owner = 0;
    circuit->wires[1].owner = 1;
    circuit->wires[2].owner = 2;
    circuit->wires[5].is_output = 1;

    /* Gate 0: a + b → wire 3 */
    circuit->gates[0].type        = GATE_ADD;
    circuit->gates[0].left_input  = 0;
    circuit->gates[0].right_input = 1;
    circuit->gates[0].output_wire = 3;

    /* Gate 1: (a+b) + c → wire 4 */
    circuit->gates[1].type        = GATE_ADD;
    circuit->gates[1].left_input  = 3;
    circuit->gates[1].right_input = 2;
    circuit->gates[1].output_wire = 4;

    /* Gate 2: sum * inv(3) → wire 5 */
    FieldElem inv3 = mpc_field_inv(3);
    circuit->gates[2].type        = GATE_SCALAR;
    circuit->gates[2].left_input  = 4;
    circuit->gates[2].scalar      = inv3;
    circuit->gates[2].output_wire = 5;

    /* Gate 3: output → wire 6 */
    circuit->gates[3].type        = GATE_OUTPUT;
    circuit->gates[3].left_input  = 5;
    circuit->gates[3].output_wire = 6;

    mpc_circuit_compute_topological_order(circuit);

    printf("Circuit:\n");
    mpc_circuit_print(circuit);
    printf("\n");

    /* BGW setup: n=5, t=1 (t < n/2 for info-theoretic security) */
    MPCSecurityParams params;
    mpc_security_params_init(&params, 5, 1, MPC_SEMI_HONEST, 0);

    BGWProtocol* bp = bgw_init(circuit, &params);

    /* Share inputs */
    FieldElem in_a[] = {bid_A};
    FieldElem in_b[] = {bid_B};
    FieldElem in_c[] = {bid_C};
    bgw_share_input(bp, 0, in_a, 1);
    bgw_share_input(bp, 1, in_b, 1);
    bgw_share_input(bp, 2, in_c, 1);

    /* Evaluate */
    printf("Evaluating via BGW (Shamir sharing + degree reduction)...\n");
    int ret = bgw_evaluate_circuit(bp);
    printf("Evaluation: %s\n\n", ret == 0 ? "OK" : "FAILED");

    /* Reconstruct output */
    FieldElem output = 0;
    bgw_reconstruct_output(bp, &output, 1);

    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  RESULT: Average bid = $%llu                          ║\n",
           (unsigned long long)output);
    if (output == expected_avg) {
        printf("║  Verification: CORRECT ✓                             ║\n");
    } else {
        printf("║  Verification: MISMATCH ✗                            ║\n");
    }
    printf("║  (Individual bids remain perfectly private)          ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    bgw_print_summary(bp);

    bgw_free(bp);
    mpc_circuit_free(circuit);

    printf("\nDone.\n");
    return 0;
}
