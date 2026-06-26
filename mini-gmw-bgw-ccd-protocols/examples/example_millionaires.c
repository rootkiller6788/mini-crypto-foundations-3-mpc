/*
 * example_millionaires.c — End-to-End GMW: Yao's Millionaires' Problem
 *
 * Two millionaires want to know who is richer WITHOUT revealing their wealth.
 *
 * Alice has wealth a, Bob has wealth b.
 * The circuit computes: a > b ? 1 : 0
 * Only this single bit is revealed.
 *
 * L6: Canonical MPC problem — Yao 1982 "Protocols for Secure Computations"
 */

#include "mpc_common.h"
#include "secret_sharing.h"
#include "gmw_protocol.h"
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>

int main(void) {
    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  GMW Protocol: Yao's Millionaires' Problem          ║\n");
    printf("║  \"Who is richer without revealing how rich?\"        ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n\n");

    /* Alice's wealth: $7M, Bob's wealth: $3M */
    int alice_millions = 7;
    int bob_millions   = 3;

    printf("Alice's wealth: $%d million\n", alice_millions);
    printf("Bob's wealth:   $%d million\n\n", bob_millions);

    /* Build the comparison circuit (2-bit for simplicity: values 0-3) */
    /* For demonstration, use 2-bit values: Alice=3, Bob=1 */
    int alice_bin = (alice_millions > 3) ? 3 : alice_millions;
    int bob_bin   = (bob_millions > 3) ? 3 : bob_millions;

    printf("Quantized to 2-bit: Alice=%d, Bob=%d\n\n", alice_bin, bob_bin);

    MPCCircuit* circuit = mpc_circuit_create_millionaires(2);
    assert(circuit != NULL);

    printf("Circuit constructed:\n");
    mpc_circuit_print(circuit);
    printf("\n");

    /* Set up GMW with 2 parties, semi-honest */
    MPCSecurityParams params;
    mpc_security_params_init(&params, 2, 1, MPC_SEMI_HONEST, 1);

    GMWProtocol* gp = gmw_init(circuit, &params);

    /* Share inputs: Alice provides a_MSB,a_LSB; Bob provides b_MSB,b_LSB */
    int a_msb = (alice_bin >> 1) & 1;
    int a_lsb = alice_bin & 1;
    int b_msb = (bob_bin >> 1) & 1;
    int b_lsb = bob_bin & 1;

    printf("Input bits: Alice=(%d,%d)  Bob=(%d,%d)\n", a_msb, a_lsb, b_msb, b_lsb);

    uint8_t alice_input[] = {(uint8_t)a_msb, (uint8_t)a_lsb};
    uint8_t bob_input[]   = {(uint8_t)b_msb, (uint8_t)b_lsb};

    gmw_share_input(gp, 0, alice_input, 2);
    gmw_share_input(gp, 1, bob_input, 2);

    /* Evaluate */
    printf("\nEvaluating circuit via GMW...\n");
    int eval_ret = gmw_evaluate_circuit(gp);
    printf("Evaluation: %s\n", eval_ret == 0 ? "OK" : "FAILED");

    /* Reconstruct output */
    uint8_t output[1] = {0};
    int n_out = gmw_reconstruct_output(gp, output, 1);
    printf("Output bits: %d\n", n_out);

    printf("\n╔══════════════════════════════════════════════════════╗\n");
    if (output[0] == 1) {
        printf("║  RESULT: Alice is richer than Bob                    ║\n");
    } else {
        printf("║  RESULT: Bob is richer than Alice                    ║\n");
    }
    printf("║  (Only this 1-bit leaked — actual wealths are safe)  ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    /* Plaintext verification */
    int plain_inputs[] = {a_msb, a_lsb, b_msb, b_lsb};
    int verified = gmw_verify(gp, plain_inputs);
    printf("\nPlaintext verification: %s\n", verified ? "PASSED ✓" : "FAILED ✗");

    gmw_print_summary(gp);

    gmw_free(gp);
    mpc_circuit_free(circuit);

    printf("\nDone.\n");
    return 0;
}
