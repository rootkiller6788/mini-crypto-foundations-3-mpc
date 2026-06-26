/**
 * @file test_gmw.c
 * @brief Tests for GMW dishonest-majority protocol
 */
#include "dishonest_majority.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>

static int run = 0, pass = 0;
#define T(n) run++; printf("  %-50s ", n)
#define P() pass++; printf("PASS\n")

static void test_gmw_init(void) {
    T("GMW init with dishonest majority");
    mpc_instance_t inst;
    /* n=3, t=2: GMW works but BGW wouldn't */
    mpc_instance_init(&inst, 3, 2, MPC_SECURITY_SEMI_HONEST,
                      MPC_CORRUPTION_STATIC, MPC_SYNC_FULLY_SYNC, true);
    gmw_protocol_t proto;
    assert(gmw_init(&proto, &inst));
    assert(proto.mpc.num_parties == 3);
    P();
}

static void test_gmw_xor(void) {
    T("GMW XOR gate");
    mpc_instance_t inst;
    mpc_instance_init(&inst, 2, 1, MPC_SECURITY_SEMI_HONEST,
                      MPC_CORRUPTION_STATIC, MPC_SYNC_FULLY_SYNC, true);
    gmw_protocol_t proto;
    gmw_init(&proto, &inst);

    gmw_input_share(&proto, 0, 1, 0, 42);
    gmw_input_share(&proto, 1, 0, 1, 43);
    assert(gmw_xor(&proto, 2, 0, 1));

    uint8_t out;
    assert(gmw_output_reveal(&proto, 2, &out));
    assert(out == 1);  /* 1 XOR 0 = 1 */
    P();
}

static void test_gmw_not(void) {
    T("GMW NOT gate");
    mpc_instance_t inst;
    mpc_instance_init(&inst, 2, 1, MPC_SECURITY_SEMI_HONEST,
                      MPC_CORRUPTION_STATIC, MPC_SYNC_FULLY_SYNC, true);
    gmw_protocol_t proto;
    gmw_init(&proto, &inst);

    gmw_input_share(&proto, 0, 0, 0, 42);
    assert(gmw_not(&proto, 1, 0));

    uint8_t out;
    assert(gmw_output_reveal(&proto, 1, &out));
    assert(out == 1);  /* NOT 0 = 1 */
    P();
}

static void test_gmw_and(void) {
    T("GMW AND gate (requires OT)");
    mpc_instance_t inst;
    mpc_instance_init(&inst, 2, 1, MPC_SECURITY_SEMI_HONEST,
                      MPC_CORRUPTION_STATIC, MPC_SYNC_FULLY_SYNC, true);
    gmw_protocol_t proto;
    gmw_init(&proto, &inst);

    gmw_input_share(&proto, 0, 1, 0, 42);
    gmw_input_share(&proto, 1, 1, 1, 43);
    assert(gmw_and(&proto, 2, 0, 1, 100));

    uint8_t out;
    assert(gmw_output_reveal(&proto, 2, &out));
    assert(out == 1);  /* 1 AND 1 = 1 */

    /* Reset and test 1 AND 0 */
    gmw_init(&proto, &inst);
    gmw_input_share(&proto, 0, 1, 0, 42);
    gmw_input_share(&proto, 1, 0, 1, 43);
    assert(gmw_and(&proto, 2, 0, 1, 100));
    assert(gmw_output_reveal(&proto, 2, &out));
    assert(out == 0);
    P();
}

static void test_gmw_or(void) {
    T("GMW OR gate (via De Morgan)");
    mpc_instance_t inst;
    mpc_instance_init(&inst, 2, 1, MPC_SECURITY_SEMI_HONEST,
                      MPC_CORRUPTION_STATIC, MPC_SYNC_FULLY_SYNC, true);
    gmw_protocol_t proto;
    gmw_init(&proto, &inst);

    gmw_input_share(&proto, 0, 0, 0, 42);
    gmw_input_share(&proto, 1, 0, 1, 43);
    assert(gmw_or(&proto, 2, 0, 1, 100));

    uint8_t out;
    assert(gmw_output_reveal(&proto, 2, &out));
    assert(out == 0);  /* 0 OR 0 = 0 */
    P();
}

static void test_gmw_nand(void) {
    T("GMW NAND gate (universal)");
    mpc_instance_t inst;
    mpc_instance_init(&inst, 2, 1, MPC_SECURITY_SEMI_HONEST,
                      MPC_CORRUPTION_STATIC, MPC_SYNC_FULLY_SYNC, true);
    gmw_protocol_t proto;
    gmw_init(&proto, &inst);

    gmw_input_share(&proto, 0, 1, 0, 42);
    gmw_input_share(&proto, 1, 1, 1, 43);
    assert(gmw_nand(&proto, 2, 0, 1, 100));

    uint8_t out;
    assert(gmw_output_reveal(&proto, 2, &out));
    assert(out == 0);  /* NAND(1,1) = 0 */
    P();
}

static void test_impossibility_theorems(void) {
    T("dishonest majority impossibility theorems");
    /* IT impossible for t >= n/2 */
    assert(dm_info_theoretic_impossible(5, 3));   /* n=5, t=3 >= 2.5 */
    assert(!dm_info_theoretic_impossible(5, 2));  /* n=5, t=2 < 2.5 */
    /* Cleve fairness */
    assert(dm_cleve_fairness_impossible(4, 2));   /* t = n/2 */
    assert(!dm_cleve_fairness_impossible(5, 2));  /* t < n/2 */
    P();
}

static void test_gmw_verify_completeness(void) {
    T("GMW completeness theorem");
    mpc_instance_t inst;
    mpc_instance_init(&inst, 3, 2, MPC_SECURITY_SEMI_HONEST,
                      MPC_CORRUPTION_STATIC, MPC_SYNC_FULLY_SYNC, true);
    gmw_protocol_t proto;
    gmw_init(&proto, &inst);
    /* GMW works for ANY t < n */
    assert(gmw_verify_completeness(&proto, 5));
    P();
}

static void test_ot_simulation(void) {
    T("1-out-of-2 OT simulation");
    mpc_field_element_t prime, m0, m1, out;
    mpcf_set_small_prime(&prime, 1009);
    mpcf_from_uint64(&m0, 111, &prime);
    mpcf_from_uint64(&m1, 222, &prime);

    dm_simulate_ot(&m0, &m1, 0, &out, 42);
    assert(mpcf_eq(&out, &m0));

    dm_simulate_ot(&m0, &m1, 1, &out, 42);
    assert(mpcf_eq(&out, &m1));
    P();
}

static void test_beaver_triple(void) {
    T("Beaver triple generation and multiplication");
    mpc_field_element_t prime;
    mpcf_set_small_prime(&prime, 1009);

    mpc_field_element_t a, b, c;
    dm_beaver_triple(&a, &b, &c, &prime, 42);
    /* Verify c = a * b */
    mpc_field_element_t expected;
    mpcf_mul(&expected, &a, &b, &prime);
    assert(mpcf_eq(&c, &expected));

    /* Test beaver multiply */
    mpc_field_element_t x, y;
    mpcf_from_uint64(&x, 7, &prime);
    mpcf_from_uint64(&y, 11, &prime);

    /* Additively share x and y */
    mpc_field_element_t sx[2], sy[2];
    ss_additive_share(sx, &x, 2, &prime, 100);
    ss_additive_share(sy, &y, 2, &prime, 200);

    /* Share a, b, c additively */
    mpc_field_element_t sa[2], sb[2], sc[2];
    ss_additive_share(sa, &a, 2, &prime, 300);
    ss_additive_share(sb, &b, 2, &prime, 400);
    ss_additive_share(sc, &c, 2, &prime, 500);

    /* Open d = x-a, e = y-b */
    mpc_field_element_t d, e, diff;
    mpcf_sub(&diff, &sx[0], &sa[0], &prime);
    mpcf_sub(&d, &diff, &sa[1], &prime); /* d = sx[0]+sx[1] - (sa[0]+sa[1]) */
    /* Actually, reconstruct d and e properly */
    mpc_field_element_t x_rec, a_rec, y_rec, b_rec;
    ss_additive_reconstruct(&x_rec, sx, 2, &prime);
    ss_additive_reconstruct(&a_rec, sa, 2, &prime);
    ss_additive_reconstruct(&y_rec, sy, 2, &prime);
    ss_additive_reconstruct(&b_rec, sb, 2, &prime);
    mpcf_sub(&d, &x_rec, &a_rec, &prime);
    mpcf_sub(&e, &y_rec, &b_rec, &prime);

    /* Compute beaver multiply share for party 0 */
    mpc_field_element_t z0;
    dm_beaver_multiply(&z0, &sx[0], &sy[0], &sa[0], &sb[0], &sc[0],
                        &d, &e, &prime, true);

    /* Compute beaver multiply share for party 1 */
    mpc_field_element_t z1;
    dm_beaver_multiply(&z1, &sx[1], &sy[1], &sa[1], &sb[1], &sc[1],
                        &d, &e, &prime, false);

    /* Reconstruct z */
    mpc_field_element_t z;
    mpcf_add(&z, &z0, &z1, &prime);
    mpcf_mul(&expected, &x, &y, &prime);
    assert(mpcf_eq(&z, &expected));
    P();
}

static void test_garbled_circuit(void) {
    T("Yao garbled circuit garble+evaluate");
    /* Simple circuit: AND gate with 2 inputs, 1 output */
    gmw_gate_t gates[1];
    gates[0].type = GMW_GATE_AND;
    gates[0].input_a = 0;
    gates[0].input_b = 1;
    gates[0].output = 2;
    gates[0].owner = 0;

    garbled_circuit_t gc;
    assert(dm_garble_circuit(&gc, gates, 1, 2, 1, 42));

    /* Evaluate with inputs (1, 1) -> 1 */
    uint8_t input_labels[64];
    memcpy(&input_labels[0], gc.wires[0].label_1, 32);
    memcpy(&input_labels[32], gc.wires[1].label_1, 32);

    uint8_t output[1];
    assert(dm_evaluate_garbled(output, &gc, input_labels, 42));
    assert(output[0] == 1);
    P();
}

int main(void) {
    printf("=== GMW/Dishonest Majority Tests ===\n\n");
    test_gmw_init();
    test_gmw_xor();
    test_gmw_not();
    test_gmw_and();
    test_gmw_or();
    test_gmw_nand();
    test_impossibility_theorems();
    test_gmw_verify_completeness();
    test_ot_simulation();
    test_beaver_triple();
    test_garbled_circuit();
    printf("\n=== Results: %d/%d passed ===\n", pass, run);
    return (pass == run) ? 0 : 1;
}
