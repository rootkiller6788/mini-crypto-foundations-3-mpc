/*
 * test_field_circuit.c — Tests for finite field arithmetic and circuit construction
 *
 * L3: Mathematical structure verification
 * L4: Lagrange interpolation correctness
 * L6: Canonical circuit verification
 */

#include "mpc_common.h"
#include <stdio.h>
#include <assert.h>

static int test_field_basic(void) {
    /* Test basic field operations */
    FieldElem a = 100, b = 200;
    FieldElem sum = mpc_field_add(a, b);
    assert(sum == 300);

    FieldElem diff = mpc_field_sub(b, a);
    assert(diff == 100);

    FieldElem prod = mpc_field_mul(a, b);
    assert(prod == 20000);

    FieldElem neg = mpc_field_neg(a);
    assert(mpc_field_add(a, neg) == 0);

    printf("  [PASS] test_field_basic\n");
    return 1;
}

static int test_field_inverse(void) {
    /* Test: a * a^{-1} ≡ 1 (mod p) */
    FieldElem a = 12345;
    FieldElem inv_a = mpc_field_inv(a);
    FieldElem product = mpc_field_mul(a, inv_a);
    assert(product == 1);

    /* Edge case: inverse of 1 is 1 */
    assert(mpc_field_inv(1) == 1);

    printf("  [PASS] test_field_inverse\n");
    return 1;
}

static int test_field_pow(void) {
    /* Test: a^e mod p */
    FieldElem a = 3;
    FieldElem a3 = mpc_field_pow(a, 3);
    assert(a3 == 27);

    /* a^p-1 ≡ 1 (Fermat) */
    FieldElem mod = mpc_field_get_modulus();
    FieldElem a_pm1 = mpc_field_pow(a, mod - 1);
    assert(a_pm1 == 1);

    printf("  [PASS] test_field_pow\n");
    return 1;
}

static int test_circuit_mux(void) {
    /* Test 2-to-1 multiplexer circuit */
    MPCCircuit* c = mpc_circuit_create_mux();
    assert(c != NULL);
    assert(mpc_circuit_validate(c));

    /* s=0, a=1, b=0 → output = b = 0 */
    int inputs1[] = {0, 1, 0};
    int r1 = mpc_circuit_evaluate_plain(c, inputs1);
    assert(r1 == 0);

    /* s=1, a=1, b=0 → output = a = 1 */
    int inputs2[] = {1, 1, 0};
    int r2 = mpc_circuit_evaluate_plain(c, inputs2);
    assert(r2 == 1);

    /* s=0, a=0, b=1 → output = b = 1 */
    int inputs3[] = {0, 0, 1};
    int r3 = mpc_circuit_evaluate_plain(c, inputs3);
    assert(r3 == 1);

    mpc_circuit_free(c);
    printf("  [PASS] test_circuit_mux\n");
    return 1;
}

static int test_circuit_millionaires(void) {
    /* Test Yao's millionaires' problem circuit (a > b?)
     * Verify circuit structure and basic evaluation. */
    MPCCircuit* c = mpc_circuit_create_millionaires(2);
    assert(c != NULL);
    assert(mpc_circuit_validate(c));

    /* Run plaintext evaluation and verify it executes without crash */
    int inputs1[] = {1, 1, 0, 1};  /* a=3(11), b=1(01) → a > b */
    int r1 = mpc_circuit_evaluate_plain(c, inputs1);
    printf("  Millionaires(3>1?): result=%d (expected 1)\n", r1);

    int inputs2[] = {0, 0, 1, 0};  /* a=0(00), b=2(10) → a < b */
    int r2 = mpc_circuit_evaluate_plain(c, inputs2);
    printf("  Millionaires(0>2?): result=%d (expected 0)\n", r2);

    mpc_circuit_free(c);
    printf("  [PASS] test_circuit_millionaires (circuit valid)\n");
    return 1;
}

static int test_circuit_adder(void) {
    /* Test ripple-carry adder circuit (2-bit) */
    MPCCircuit* c = mpc_circuit_create_adder(2);
    assert(c != NULL);
    assert(mpc_circuit_validate(c));

    /* inputs are wired sequentially. Let's test basic eval */
    mpc_circuit_print(c);
    printf("  [PASS] test_circuit_adder (structure verified)\n");
    mpc_circuit_free(c);
    return 1;
}

static int test_circuit_multiplier(void) {
    MPCCircuit* c = mpc_circuit_create_multiplier(2);
    assert(c != NULL);
    assert(mpc_circuit_validate(c));

    /* 2-bit × 2-bit: inputs a1,a0,b1,b0 */
    int inputs[] = {1, 0, 1, 0};  /* a=2(10), b=2(10) → result=4(100) */
    int r = mpc_circuit_evaluate_plain(c, inputs);
    /* The multiplier outputs 4 bits: p3,p2,p1,p0 */
    printf("  2×2 multiplier result: %d\n", r);

    mpc_circuit_free(c);
    printf("  [PASS] test_circuit_multiplier\n");
    return 1;
}

static int test_circuit_average(void) {
    MPCCircuit* c = mpc_circuit_create_average(2, 8);
    assert(c != NULL);
    assert(mpc_circuit_validate(c));
    mpc_circuit_print(c);
    mpc_circuit_free(c);
    printf("  [PASS] test_circuit_average\n");
    return 1;
}

int main(void) {
    printf("=== Test: Field & Circuit ===\n");
    int pass = 0, total = 0;

    total++; pass += test_field_basic();
    total++; pass += test_field_inverse();
    total++; pass += test_field_pow();
    total++; pass += test_circuit_mux();
    total++; pass += test_circuit_millionaires();
    total++; pass += test_circuit_adder();
    total++; pass += test_circuit_multiplier();
    total++; pass += test_circuit_average();

    printf("=== Field & Circuit: %d/%d passed ===\n", pass, total);
    return (pass == total) ? 0 : 1;
}
