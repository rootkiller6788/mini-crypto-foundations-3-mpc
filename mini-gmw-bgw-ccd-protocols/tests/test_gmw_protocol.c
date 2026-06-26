/*
 * test_gmw_protocol.c — Tests for GMW Protocol (XOR shares + OT)
 *
 * L2: GMW core concepts — XOR sharing, OT for AND
 * L4: GMW semi-honest security verification
 * L5: GMW evaluation correctness
 */

#include "mpc_common.h"
#include "secret_sharing.h"
#include "gmw_protocol.h"
#include <stdio.h>
#include <assert.h>

static int test_gmw_ot_session(void) {
    /* Test 1-out-of-4 OT for GMW AND gate */
    uint8_t s_a = 1, s_b = 0;  /* Sender's shares */
    uint8_t r_a = 0, r_b = 1;  /* Receiver's shares */

    GMWOTSession* ot = gmw_ot_session_create(2, s_a, s_b, r_a, r_b);
    assert(ot != NULL);

    /* Sender prepares 4 ciphertexts */
    uint8_t ct[4];
    gmw_ot_sender_prepare(ot, ct);

    /* Receiver selects one */
    uint8_t selected = gmw_ot_receiver_choose(ot, ct);

    /* Verify: the OT-produced result should reconstruct to a∧b */
    /* a = s_a ⊕ r_a = 1⊕0 = 1; b = s_b ⊕ r_b = 0⊕1 = 1; a∧b = 1 */
    uint8_t a = s_a ^ r_a;  /* = 1 */
    uint8_t b = s_b ^ r_b;  /* = 1 */
    uint8_t expected_and = a & b;  /* = 1 */

    /* Sender's total share: σ ⊕ (s_a ∧ s_b)
     * Receiver's total share: selected ⊕ (r_a ∧ r_b) */
    uint8_t sender_share   = ot->sender_random ^ (s_a & s_b);
    uint8_t receiver_local = r_a & r_b;  /* = 0 */
    uint8_t receiver_share = selected ^ receiver_local;

    uint8_t reconstructed = sender_share ^ receiver_share;
    assert(reconstructed == expected_and);

    /* Verify using the built-in verifier */
    int verified = gmw_ot_verify(ot, selected, receiver_local);
    assert(verified == 1);

    free(ot);
    printf("  [PASS] test_gmw_ot_session\n");
    return 1;
}

static int test_gmw_protocol_mux(void) {
    /* Test GMW on a 2-to-1 multiplexer circuit.
     * The mux circuit has 3 inputs (s, a, b) owned by 3 different parties.
     * We need 3 parties for GMW. */
    MPCCircuit* circuit = mpc_circuit_create_mux();
    assert(circuit != NULL);

    MPCSecurityParams params;
    mpc_security_params_init(&params, 3, 1, MPC_SEMI_HONEST, 1);

    GMWProtocol* gp = gmw_init(circuit, &params);
    assert(gp != NULL);

    /* Party 0 provides s=1, Party 1 provides a=1, Party 2 provides b=0
     * Result: mux(1,1,0) = 1 */
    uint8_t p0_inputs[] = {1};  /* s=1 */
    uint8_t p1_inputs[] = {1};  /* a=1 */
    uint8_t p2_inputs[] = {0};  /* b=0 */
    gmw_share_input(gp, 0, p0_inputs, 1);
    gmw_share_input(gp, 1, p1_inputs, 1);
    gmw_share_input(gp, 2, p2_inputs, 1);

    /* Evaluate the circuit */
    int eval_ok = gmw_evaluate_circuit(gp);
    assert(eval_ok == 0);

    /* Reconstruct output */
    uint8_t output[1];
    int n_out = gmw_reconstruct_output(gp, output, 1);
    assert(n_out > 0);

    /* s=1 → select a=1 → output should be 1 */
    assert(output[0] == 1);

    gmw_print_summary(gp);
    gmw_free(gp);
    mpc_circuit_free(circuit);
    printf("  [PASS] test_gmw_protocol_mux\n");
    return 1;
}

static int test_gmw_verification(void) {
    /* Verify GMW output matches plaintext evaluation.
     * Use 3 parties to match the mux circuit's 3 input owners. */
    MPCCircuit* circuit = mpc_circuit_create_mux();
    MPCSecurityParams params;
    mpc_security_params_init(&params, 3, 1, MPC_SEMI_HONEST, 1);

    GMWProtocol* gp = gmw_init(circuit, &params);

    uint8_t p0[] = {1};  /* s=1 */
    uint8_t p1[] = {0};  /* a=0 */
    uint8_t p2[] = {1};  /* b=1 */
    gmw_share_input(gp, 0, p0, 1);
    gmw_share_input(gp, 1, p1, 1);
    gmw_share_input(gp, 2, p2, 1);
    gmw_evaluate_circuit(gp);

    /* Plaintext evaluation for comparison: s=1,a=0,b=1 → select a=0 */
    int plain_inputs[] = {1, 0, 1};
    int verified = gmw_verify(gp, plain_inputs);
    assert(verified == 1);

    gmw_free(gp);
    mpc_circuit_free(circuit);
    printf("  [PASS] test_gmw_verification\n");
    return 1;
}

static int test_gmw_view_simulation(void) {
    /* Verify that we can simulate a corrupted party's view */
    MPCCircuit* circuit = mpc_circuit_create_mux();
    MPCSecurityParams params;
    mpc_security_params_init(&params, 3, 1, MPC_SEMI_HONEST, 1);

    GMWProtocol* gp = gmw_init(circuit, &params);

    uint8_t p0[] = {0};  /* s=0 */
    uint8_t p1[] = {0};  /* a=0 */
    uint8_t p2[] = {0};  /* b=0 */
    gmw_share_input(gp, 0, p0, 1);
    gmw_share_input(gp, 1, p1, 1);
    gmw_share_input(gp, 2, p2, 1);
    gmw_evaluate_circuit(gp);

    uint8_t sim_view[1024];
    int sim_bytes = gmw_simulate_view(gp, 0, sim_view);
    assert(sim_bytes > 0);

    gmw_free(gp);
    mpc_circuit_free(circuit);
    printf("  [PASS] test_gmw_view_simulation\n");
    return 1;
}

static int test_gmw_communication_complexity(void) {
    MPCCircuit* circuit = mpc_circuit_create_mux();
    MPCSecurityParams params;
    mpc_security_params_init(&params, 2, 1, MPC_SEMI_HONEST, 1);

    GMWProtocol* gp = gmw_init(circuit, &params);
    uint8_t p0[] = {0, 1};
    uint8_t p1[] = {1};
    gmw_share_input(gp, 0, p0, 2);
    gmw_share_input(gp, 1, p1, 1);
    gmw_evaluate_circuit(gp);

    int64_t comms = gmw_communication_complexity(gp);
    assert(comms > 0);
    printf("  Communication: %lld bits\n", (long long)comms);

    gmw_free(gp);
    mpc_circuit_free(circuit);
    printf("  [PASS] test_gmw_communication_complexity\n");
    return 1;
}

int main(void) {
    printf("=== Test: GMW Protocol ===\n");
    int pass = 0, total = 0;

    total++; pass += test_gmw_ot_session();
    total++; pass += test_gmw_protocol_mux();
    total++; pass += test_gmw_verification();
    total++; pass += test_gmw_view_simulation();
    total++; pass += test_gmw_communication_complexity();

    printf("=== GMW Protocol: %d/%d passed ===\n", pass, total);
    return (pass == total) ? 0 : 1;
}
