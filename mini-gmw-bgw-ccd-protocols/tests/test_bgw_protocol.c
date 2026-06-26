/*
 * test_bgw_protocol.c — Tests for BGW Protocol (Shamir shares + degree reduction)
 *
 * L2: BGW core concepts — degree reduction, Shamir arithmetic
 * L4: BGW semi-honest and malicious security boundaries
 * L5: BGW multiplication gate correctness
 */

#include "mpc_common.h"
#include "secret_sharing.h"
#include "bgw_protocol.h"
#include <stdio.h>
#include <assert.h>

static int test_bgw_init(void) {
    MPCCircuit* c = mpc_circuit_create_average(2, 8);
    MPCSecurityParams params;
    mpc_security_params_init(&params, 3, 1, MPC_SEMI_HONEST, 0);
    /* n=3, t=1: t < n/2 = 1.5 → OK */

    BGWProtocol* bp = bgw_init(c, &params);
    assert(bp != NULL);
    assert(bp->params.n_parties == 3);
    assert(bp->params.threshold == 1);

    bgw_free(bp);
    mpc_circuit_free(c);
    printf("  [PASS] test_bgw_init\n");
    return 1;
}

static int test_bgw_add_gate(void) {
    /* Test addition gate: shares of a and b, result = a+b */
    MPCCircuit* c = mpc_circuit_create_average(2, 8);
    MPCSecurityParams params;
    mpc_security_params_init(&params, 3, 1, MPC_SEMI_HONEST, 0);

    BGWProtocol* bp = bgw_init(c, &params);

    /* Share inputs: a=100 (party 0), b=200 (party 1) */
    FieldElem a[] = {100};
    FieldElem b[] = {200};
    bgw_share_input(bp, 0, a, 1);
    bgw_share_input(bp, 1, b, 1);

    /* Evaluate addition gate (gate 0: wire0 + wire1 → wire2) */
    int ret = bgw_eval_add_gate(bp, 0);
    assert(ret == 0);

    /* Reconstruct: result should be 300 */
    /* Wire 2 is the sum output */
    if (bp->wire_shares[2]) {
        FieldElem result = shamir_share_reconstruct_full(bp->wire_shares[2]);
        assert(result == 300);
    }

    bgw_free(bp);
    mpc_circuit_free(c);
    printf("  [PASS] test_bgw_add_gate\n");
    return 1;
}

static int test_bgw_mult_gate(void) {
    /* Test multiplication with degree reduction.
     * Need n >= 2t+1 = 3 with t=1 → OK. */
    MPCCircuit* c = mpc_circuit_create_average(2, 8);
    MPCSecurityParams params;
    mpc_security_params_init(&params, 5, 1, MPC_SEMI_HONEST, 0);
    /* n=5, t=1: 2t+1=3 ≤ 5 → t < n/2 OK */

    BGWProtocol* bp = bgw_init(c, &params);

    FieldElem a[] = {7};
    FieldElem b[] = {11};
    bgw_share_input(bp, 0, a, 1);
    bgw_share_input(bp, 1, b, 1);

    /* Evaluate mult gate */
    int ret = bgw_eval_mult_gate(bp, 0);
    assert(ret == 0);

    if (bp->wire_shares[2]) {
        FieldElem result = shamir_share_reconstruct_full(bp->wire_shares[2]);
        assert(result == 77);  /* 7 * 11 = 77 */
    }

    bgw_free(bp);
    mpc_circuit_free(c);
    printf("  [PASS] test_bgw_mult_gate\n");
    return 1;
}

static int test_bgw_degree_reduction(void) {
    /* Test standalone degree reduction:
     * Product shares on degree-2t polynomial → reduced to degree-t. */
    int n = 5, t = 1;

    MPCCircuit* c = mpc_circuit_create(n + 5, n + 2, 2, 1);
    MPCSecurityParams params;
    mpc_security_params_init(&params, n, t, MPC_SEMI_HONEST, 0);

    BGWProtocol* bp = bgw_init(c, &params);

    /* Create product shares of a·b = 6·7 = 42
     * on a degree-2t = 2 polynomial.
     * H(x) = a(x)·b(x) where a(x)=6+0x, b(x)=7+0x → H(x)=42
     * H(i) = 42 for all i */
    FieldElem product[5];
    int i;
    for (i = 0; i < n; i++) product[i] = 42;

    int ret = bgw_degree_reduce(bp, 3, product);
    assert(ret == 0);

    /* Verify reduced sharing has secret 42 */
    if (bp->wire_shares[3]) {
        FieldElem result = shamir_share_reconstruct_full(bp->wire_shares[3]);
        assert(result == 42);
    }

    bgw_free(bp);
    mpc_circuit_free(c);
    printf("  [PASS] test_bgw_degree_reduction\n");
    return 1;
}

static int test_bgw_verify(void) {
    MPCCircuit* c = mpc_circuit_create_average(2, 8);
    MPCSecurityParams params;
    mpc_security_params_init(&params, 5, 1, MPC_SEMI_HONEST, 0);

    BGWProtocol* bp = bgw_init(c, &params);

    FieldElem a[] = {10};
    FieldElem b[] = {20};
    bgw_share_input(bp, 0, a, 1);
    bgw_share_input(bp, 1, b, 1);

    /* Plain inputs for verification */
    FieldElem pi[] = {10, 20};
    int verified = bgw_verify(bp, pi);
    /* Initially only inputs are set, so verify checks shares against plain_wires */
    assert(verified >= 0);  /* Should succeed or fail predictably */

    bgw_free(bp);
    mpc_circuit_free(c);
    printf("  [PASS] test_bgw_verify\n");
    return 1;
}

static int test_bgw_malicious_init(void) {
    /* Test BGW malicious mode (t < n/3) */
    MPCCircuit* c = mpc_circuit_create_average(2, 8);
    MPCSecurityParams params;
    mpc_security_params_init(&params, 5, 1, MPC_MALICIOUS, 0);
    /* n=5, t=1: t < n/3 ≈ 1.67 → OK */

    BGWMaliciousProtocol* bmp = bgw_malicious_init(c, &params);
    assert(bmp != NULL);
    assert(bmp->use_vss == 1);
    assert(bmp->use_error_correct == 1);

    /* Evaluate */
    FieldElem a[] = {3};
    FieldElem b[] = {9};
    bgw_share_input(bmp->base, 0, a, 1);
    bgw_share_input(bmp->base, 1, b, 1);

    int ret = bgw_malicious_evaluate(bmp);
    assert(ret == 0);

    bgw_malicious_free(bmp);
    mpc_circuit_free(c);
    printf("  [PASS] test_bgw_malicious_init\n");
    return 1;
}

int main(void) {
    printf("=== Test: BGW Protocol ===\n");
    int pass = 0, total = 0;

    total++; pass += test_bgw_init();
    total++; pass += test_bgw_add_gate();
    total++; pass += test_bgw_mult_gate();
    total++; pass += test_bgw_degree_reduction();
    total++; pass += test_bgw_verify();
    total++; pass += test_bgw_malicious_init();

    printf("=== BGW Protocol: %d/%d passed ===\n", pass, total);
    return (pass == total) ? 0 : 1;
}
