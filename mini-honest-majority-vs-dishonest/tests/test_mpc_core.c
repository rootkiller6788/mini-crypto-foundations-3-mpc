/**
 * @file test_mpc_core.c
 * @brief Tests for MPC core — field arithmetic, feasibility, instances
 *
 * Each test verifies a specific theorem or invariant.
 */

#include "mpc_core.h"
#include <stdio.h>
#include <assert.h>
#include <string.h>

static int tests_run = 0;
static int tests_passed = 0;
#define TEST(name) tests_run++; printf("  %-50s ", name)
#define PASS() tests_passed++; printf("PASS\n")
#define FAIL(msg) printf("FAIL: %s\n", msg)

/* ------ Field Arithmetic Tests (L3) ------ */

static void test_field_add_sub(void) {
    TEST("field add/sub with small prime");
    mpc_field_element_t prime, a, b, sum, diff, zero;
    mpcf_set_small_prime(&prime, 101);
    mpcf_from_uint64(&a, 60, &prime);
    mpcf_from_uint64(&b, 50, &prime);

    mpcf_add(&sum, &a, &b, &prime);
    /* 60 + 50 = 110, 110 mod 101 = 9 */
    mpcf_from_uint64(&zero, 9, &prime);
    assert(mpcf_eq(&sum, &zero));
    assert(!mpcf_is_zero(&sum));

    mpcf_sub(&diff, &a, &b, &prime);
    /* 60 - 50 = 10 mod 101 */
    mpcf_from_uint64(&zero, 10, &prime);
    assert(mpcf_eq(&diff, &zero));

    /* Wrap-around subtraction: 50 - 60 = -10 mod 101 = 91 */
    mpcf_sub(&diff, &b, &a, &prime);
    mpcf_from_uint64(&zero, 91, &prime);
    assert(mpcf_eq(&diff, &zero));
    PASS();
}

static void test_field_mul(void) {
    TEST("field multiply mod small prime");
    mpc_field_element_t prime, a, b, prod, expected;
    mpcf_set_small_prime(&prime, 101);
    mpcf_from_uint64(&a, 10, &prime);
    mpcf_from_uint64(&b, 20, &prime);
    mpcf_mul(&prod, &a, &b, &prime);
    /* 10 * 20 = 200 mod 101 = 200 - 101 = 99 */
    mpcf_from_uint64(&expected, 99, &prime);
    assert(mpcf_eq(&prod, &expected));
    PASS();
}

static void test_field_inv(void) {
    TEST("field modular inverse");
    mpc_field_element_t prime, a, inv, prod, one;
    mpcf_set_small_prime(&prime, 101);
    mpcf_from_uint64(&a, 10, &prime);  /* 10^{-1} mod 101 = 10*? = 1 mod 101,
                                        * 10*71 = 710 = 7*101 + 3... let's just check */
    mpcf_from_uint64(&one, 1, &prime);

    bool ok = mpcf_inv(&inv, &a, &prime);
    assert(ok);
    mpcf_mul(&prod, &a, &inv, &prime);
    assert(mpcf_eq(&prod, &one));

    /* Zero has no inverse */
    mpcf_from_uint64(&a, 0, &prime);
    ok = mpcf_inv(&inv, &a, &prime);
    assert(!ok);
    PASS();
}

static void test_field_standard_prime(void) {
    TEST("standard 256-bit prime set");
    mpc_field_element_t prime;
    mpcf_set_standard_prime(&prime);
    /* Standard prime should not be zero */
    assert(!mpcf_is_zero(&prime));
    /* prime > 0 */
    mpc_field_element_t zero;
    mpcf_from_uint64(&zero, 0, &prime);
    assert(!mpcf_eq(&prime, &zero));
    PASS();
}

static void test_field_copy_eq(void) {
    TEST("field copy and equality");
    mpc_field_element_t prime, a, b;
    mpcf_set_small_prime(&prime, 23);
    mpcf_from_uint64(&a, 7, &prime);
    mpcf_copy(&b, &a);
    assert(mpcf_eq(&a, &b));
    mpcf_from_uint64(&b, 8, &prime);
    assert(!mpcf_eq(&a, &b));
    PASS();
}

/* ------ MPC Instance Tests (L1) ------ */

static void test_instance_init(void) {
    TEST("MPC instance initialization");
    mpc_instance_t inst;
    bool ok = mpc_instance_init(&inst, 4, 1, MPC_SECURITY_SEMI_HONEST,
                                MPC_CORRUPTION_STATIC, MPC_SYNC_FULLY_SYNC, true);
    assert(ok);
    assert(inst.num_parties == 4);
    assert(inst.threshold == 1);
    assert(inst.round == 0);
    assert(inst.security == MPC_SECURITY_SEMI_HONEST);
    PASS();
}

static void test_instance_invalid(void) {
    TEST("MPC instance invalid parameters");
    mpc_instance_t inst;
    bool ok = mpc_instance_init(&inst, 1, 0, MPC_SECURITY_SEMI_HONEST,
                                MPC_CORRUPTION_STATIC, MPC_SYNC_FULLY_SYNC, true);
    assert(!ok);  /* n must be >= 2 */

    ok = mpc_instance_init(&inst, 4, 4, MPC_SECURITY_SEMI_HONEST,
                           MPC_CORRUPTION_STATIC, MPC_SYNC_FULLY_SYNC, true);
    assert(!ok);  /* t must be < n */
    PASS();
}

static void test_corrupt_party(void) {
    TEST("party corruption and threshold check");
    mpc_instance_t inst;
    mpc_instance_init(&inst, 5, 2, MPC_SECURITY_SEMI_HONEST,
                      MPC_CORRUPTION_STATIC, MPC_SYNC_FULLY_SYNC, true);

    assert(mpc_corrupted_count(&inst) == 0);
    assert(mpc_verify_threshold(&inst));

    mpc_corrupt_party(&inst, 0);
    mpc_corrupt_party(&inst, 1);
    assert(mpc_corrupted_count(&inst) == 2);
    assert(mpc_verify_threshold(&inst));  /* 2 <= 2 */

    mpc_corrupt_party(&inst, 2);
    assert(mpc_corrupted_count(&inst) == 3);
    assert(!mpc_verify_threshold(&inst)); /* 3 > 2 */
    PASS();
}

/* ------ Feasibility Tests (L2, L4) ------ */

static void test_info_theoretic_feasibility(void) {
    TEST("info-theoretic feasibility bounds");
    /* t < n/2 with broadcast: feasible */
    assert(mpc_info_theoretic_feasible(5, 2, true));   /* 2 < 2.5 */
    assert(!mpc_info_theoretic_feasible(5, 3, true));  /* 3 >= 2.5 */

    /* t < n/3 without broadcast: feasible */
    assert(mpc_info_theoretic_feasible(10, 3, false));  /* 3 < 3.33 */
    assert(!mpc_info_theoretic_feasible(10, 4, false)); /* 4 >= 3.33 */
    PASS();
}

static void test_gtd_possible(void) {
    TEST("guaranteed output delivery (Cleve bound)");
    assert(mpc_guaranteed_delivery_possible(5, 2));   /* t < n/2 */
    assert(!mpc_guaranteed_delivery_possible(5, 3));  /* t >= n/2 */
    assert(mpc_guaranteed_delivery_possible(4, 1));   /* t < n/2 */
    assert(!mpc_guaranteed_delivery_possible(4, 2));  /* t == n/2 */
    PASS();
}

static void test_classify_majority(void) {
    TEST("majority type classification");
    /* t < n/3, no broadcast => honest strict */
    assert(mpc_classify_majority(10, 2, false) == MPC_MAJORITY_HONEST_STRICT);
    /* t < n/2, broadcast => honest strict */
    assert(mpc_classify_majority(5, 2, true) == MPC_MAJORITY_HONEST_STRICT);
    /* t < n/2, no broadcast => computational */
    assert(mpc_classify_majority(5, 2, false) == MPC_MAJORITY_HONEST_CRYPTOGRAPHIC);
    /* t >= n/2 => dishonest */
    assert(mpc_classify_majority(5, 3, true) == MPC_MAJORITY_DISHONEST);
    PASS();
}

static void test_achievable_output(void) {
    TEST("achievable output type");
    assert(mpc_achievable_output(10, 2) == MPC_OUTPUT_GUARANTEED_DELIVERY);
    assert(mpc_achievable_output(5, 2) == MPC_OUTPUT_FAIR);
    assert(mpc_achievable_output(5, 3) == MPC_OUTPUT_UNFAIR);
    PASS();
}

static void test_round_lower_bound(void) {
    TEST("round complexity lower bound (GIKR 2002)");
    /* Single output: 1 round always */
    assert(mpc_round_lower_bound(5, 4, true) == 1);
    /* Dishonest majority, multi-output: 2 rounds */
    assert(mpc_round_lower_bound(5, 3, false) == 2);
    /* Honest majority, multi-output: 1 round */
    assert(mpc_round_lower_bound(5, 2, false) == 1);
    PASS();
}

int main(void) {
    printf("=== MPC Core Tests ===\n\n");

    test_field_add_sub();
    test_field_mul();
    test_field_inv();
    test_field_standard_prime();
    test_field_copy_eq();
    test_instance_init();
    test_instance_invalid();
    test_corrupt_party();
    test_info_theoretic_feasibility();
    test_gtd_possible();
    test_classify_majority();
    test_achievable_output();
    test_round_lower_bound();

    printf("\n=== Results: %d/%d passed ===\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
