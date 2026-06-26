/**
 * @file test_bgw.c
 * @brief Tests for BGW honest-majority protocol
 */
#include "honest_majority.h"
#include <stdio.h>
#include <assert.h>

static int run = 0, pass = 0;
#define T(n) run++; printf("  %-50s ", n)
#define P() pass++; printf("PASS\n")

static void test_bgw_init_precondition(void) {
    T("BGW init with honest majority");
    mpc_instance_t inst;
    mpc_instance_init(&inst, 4, 1, MPC_SECURITY_SEMI_HONEST,
                      MPC_CORRUPTION_STATIC, MPC_SYNC_FULLY_SYNC, true);
    bgw_protocol_t proto;
    assert(bgw_init(&proto, &inst));
    assert(bgw_check_majority_precondition(&inst, true));
    P();
}

static void test_bgw_init_dishonest_rejected(void) {
    T("BGW rejects dishonest majority");
    mpc_instance_t inst;
    mpc_instance_init(&inst, 4, 2, MPC_SECURITY_SEMI_HONEST,
                      MPC_CORRUPTION_STATIC, MPC_SYNC_FULLY_SYNC, true);
    bgw_protocol_t proto;
    /* t >= n/2 => BGW should reject */
    assert(!bgw_init(&proto, &inst));
    P();
}

static void test_bgw_add_sub_cmul(void) {
    T("BGW addition, subtraction, constant mul");
    mpc_instance_t inst;
    mpc_instance_init(&inst, 4, 1, MPC_SECURITY_SEMI_HONEST,
                      MPC_CORRUPTION_STATIC, MPC_SYNC_FULLY_SYNC, true);
    /* Use small prime for testing */
    mpcf_set_small_prime(&inst.field_prime, 1009);

    bgw_protocol_t proto;
    assert(bgw_init(&proto, &inst));

    mpc_field_element_t val_a, val_b, val_c;
    mpcf_from_uint64(&val_a, 10, &inst.field_prime);
    mpcf_from_uint64(&val_b, 20, &inst.field_prime);
    mpcf_from_uint64(&val_c, 3, &inst.field_prime);

    bgw_input_share(&proto, 0, &val_a, 0, 1);
    bgw_input_share(&proto, 1, &val_b, 0, 2);
    bgw_input_share(&proto, 2, &val_c, 0, 3);

    /* [3] = [0] + [1] => 10+20=30 */
    assert(bgw_add(&proto, 3, 0, 1));
    mpc_field_element_t out;
    assert(bgw_output_reveal(&proto, 3, &out));
    mpc_field_element_t exp;
    mpcf_from_uint64(&exp, 30, &inst.field_prime);
    assert(mpcf_eq(&out, &exp));

    /* [4] = [0] - [1] => 10-20=-10 mod 1009 = 999 */
    assert(bgw_sub(&proto, 4, 0, 1));
    assert(bgw_output_reveal(&proto, 4, &out));
    mpcf_from_uint64(&exp, 999, &inst.field_prime);
    assert(mpcf_eq(&out, &exp));

    /* [5] = 3 * [0] => 30 */
    assert(bgw_cmul(&proto, 5, 0, &val_c));
    assert(bgw_output_reveal(&proto, 5, &out));
    mpcf_from_uint64(&exp, 30, &inst.field_prime);
    assert(mpcf_eq(&out, &exp));
    P();
}

static void test_bgw_mul(void) {
    T("BGW multiplication with degree reduction");
    mpc_instance_t inst;
    mpc_instance_init(&inst, 5, 2, MPC_SECURITY_SEMI_HONEST,
                      MPC_CORRUPTION_STATIC, MPC_SYNC_FULLY_SYNC, true);
    mpcf_set_small_prime(&inst.field_prime, 1009);

    bgw_protocol_t proto;
    assert(bgw_init(&proto, &inst));

    mpc_field_element_t va, vb;
    mpcf_from_uint64(&va, 7, &inst.field_prime);
    mpcf_from_uint64(&vb, 11, &inst.field_prime);

    bgw_input_share(&proto, 0, &va, 0, 1);
    bgw_input_share(&proto, 1, &vb, 0, 2);
    assert(bgw_mul(&proto, 2, 0, 1, 42));

    mpc_field_element_t out;
    assert(bgw_output_reveal(&proto, 2, &out));
    mpc_field_element_t exp;
    mpcf_from_uint64(&exp, 77, &inst.field_prime);
    assert(mpcf_eq(&out, &exp));
    P();
}

static void test_bgw_verify_completeness(void) {
    T("BGW completeness theorem verification");
    mpc_instance_t inst;
    mpc_instance_init(&inst, 5, 2, MPC_SECURITY_SEMI_HONEST,
                      MPC_CORRUPTION_STATIC, MPC_SYNC_FULLY_SYNC, true);
    bgw_protocol_t proto;
    assert(bgw_init(&proto, &inst));
    assert(bgw_verify_completeness(&proto, 10));
    P();
}

static void test_vss(void) {
    T("Verifiable Secret Sharing");
    mpc_field_element_t prime, secret;
    mpcf_set_small_prime(&prime, 1009);
    mpcf_from_uint64(&secret, 42, &prime);

    mpc_share_t shares[10];
    assert(bgw_vss_share(shares, &secret, 5, 2, &prime, 42));

    uint32_t invalid = bgw_vss_verify(shares, 5, 2, &prime);
    assert(invalid == 0);  /* All valid */

    /* Corrupt one share */
    mpcf_from_uint64(&shares[3].y, 0, &prime);
    invalid = bgw_vss_verify(shares, 5, 2, &prime);
    assert(invalid > 0);  /* Corruption detected */
    P();
}

static void test_feasibility_bound(void) {
    T("Honest majority feasibility bound");
    mpc_majority_type_t maj;
    mpc_output_type_t out;
    /* n=10, t=3: CCD regime, t < n/3 */
    assert(hm_mpc_feasibility_bound(10, 3, &maj, &out));
    assert(maj == MPC_MAJORITY_HONEST_STRICT);
    assert(out == MPC_OUTPUT_GUARANTEED_DELIVERY);

    /* n=5, t=2: BGW regime but t not < n/3 */
    assert(hm_mpc_feasibility_bound(5, 2, &maj, &out));
    assert(maj == MPC_MAJORITY_HONEST_CRYPTOGRAPHIC);
    assert(out == MPC_OUTPUT_FAIR);

    /* n=5, t=3: dishonest majority */
    assert(hm_mpc_feasibility_bound(5, 3, &maj, &out));
    assert(maj == MPC_MAJORITY_DISHONEST);
    assert(out == MPC_OUTPUT_UNFAIR);
    P();
}

static void test_ccd_precondition(void) {
    T("CCD precondition t < n/3");
    mpc_instance_t inst;

    /* n=9, t=2 => 2 < 3, ok */
    mpc_instance_init(&inst, 9, 2, MPC_SECURITY_SEMI_HONEST,
                      MPC_CORRUPTION_STATIC, MPC_SYNC_FULLY_SYNC, false);
    assert(ccd_check_precondition(&inst));

    /* n=6, t=2 => 2 < 2? no, 2*3=6, not strictly less */
    mpc_instance_init(&inst, 6, 2, MPC_SECURITY_SEMI_HONEST,
                      MPC_CORRUPTION_STATIC, MPC_SYNC_FULLY_SYNC, false);
    /* 3*t = 6, n = 6, t < n/3 => 3t < n => 6 < 6 => false */
    assert(!ccd_check_precondition(&inst));
    P();
}

int main(void) {
    printf("=== BGW/CCD Protocol Tests ===\n\n");
    test_bgw_init_precondition();
    test_bgw_init_dishonest_rejected();
    test_bgw_add_sub_cmul();
    test_bgw_mul();
    test_bgw_verify_completeness();
    test_vss();
    test_feasibility_bound();
    test_ccd_precondition();
    printf("\n=== Results: %d/%d passed ===\n", pass, run);
    return (pass == run) ? 0 : 1;
}
