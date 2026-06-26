/**
 * @file test_secret_sharing.c
 * @brief Tests for Shamir, additive, replicated secret sharing
 */

#include "secret_sharing.h"
#include "mpc_core.h"
#include <stdio.h>
#include <assert.h>

static int tests_run = 0, tests_passed = 0;
#define TEST(n) tests_run++; printf("  %-50s ", n)
#define PASS() tests_passed++; printf("PASS\n")
#define FAIL(m) printf("FAIL: %s\n", m)

static void test_shamir_share_reconstruct(void) {
    TEST("Shamir (t,n)-share and reconstruct");
    mpc_field_element_t prime, secret, reconstructed;
    mpcf_set_small_prime(&prime, 1009);
    mpcf_from_uint64(&secret, 123, &prime);

    mpc_share_t shares[10];
    bool ok = ss_shamir_share(shares, &secret, 5, 2, &prime, 42);
    assert(ok);

    /* Reconstruct from first 3 shares (t+1=3) */
    mpc_share_set_t share_set;
    share_set.count = 3;
    share_set.threshold = 2;
    for (int i = 0; i < 3; i++) share_set.shares[i] = shares[i];

    ok = ss_shamir_reconstruct(&reconstructed, &share_set, &prime);
    assert(ok);
    assert(mpcf_eq(&reconstructed, &secret));
    PASS();
}

static void test_shamir_privacy(void) {
    TEST("Shamir privacy: t shares reveal nothing");
    mpc_field_element_t prime, secret;
    mpcf_set_small_prime(&prime, 1009);
    mpcf_from_uint64(&secret, 123, &prime);

    mpc_share_t shares[10];
    ss_shamir_share(shares, &secret, 5, 3, &prime, 42);

    /* 3 shares: perfect privacy */
    mpc_share_set_t priv_set;
    priv_set.count = 3;
    priv_set.threshold = 3;
    for (int i = 0; i < 3; i++) priv_set.shares[i] = shares[i];
    assert(ss_privacy_guarantee(&priv_set, 3) == 1);

    /* 4 shares: secret determined */
    priv_set.count = 4;
    priv_set.shares[3] = shares[3];
    assert(ss_privacy_guarantee(&priv_set, 3) == 0);
    PASS();
}

static void test_verify_shares(void) {
    TEST("share consistency verification");
    mpc_field_element_t prime, secret;
    mpcf_set_small_prime(&prime, 1009);
    mpcf_from_uint64(&secret, 42, &prime);

    mpc_share_t shares[10];
    ss_shamir_share(shares, &secret, 5, 2, &prime, 42);

    mpc_share_set_t share_set;
    share_set.threshold = 2;
    share_set.count = 5;
    for (int i = 0; i < 5; i++) share_set.shares[i] = shares[i];
    assert(ss_verify_shares(&share_set, &prime));

    /* Corrupt a share */
    mpcf_from_uint64(&share_set.shares[4].y, 999, &prime);
    /* With only 5 shares and threshold 2, we can detect inconsistency */
    assert(!ss_verify_shares(&share_set, &prime));
    PASS();
}

static void test_additive_sharing(void) {
    TEST("additive secret sharing");
    mpc_field_element_t prime, secret, reconstructed;
    mpcf_set_small_prime(&prime, 1009);
    mpcf_from_uint64(&secret, 456, &prime);

    mpc_field_element_t shares[10];
    ss_additive_share(shares, &secret, 5, &prime, 99);
    ss_additive_reconstruct(&reconstructed, shares, 5, &prime);
    assert(mpcf_eq(&reconstructed, &secret));
    PASS();
}

static void test_replicated_3pc(void) {
    TEST("3-party replicated sharing");
    mpc_field_element_t prime, secret, reconstructed;
    mpcf_set_small_prime(&prime, 1009);
    mpcf_from_uint64(&secret, 789, &prime);

    mpc_field_element_t shares[3][2];
    ss_replicated_share_3pc(shares, &secret, &prime, 123);
    ss_replicated_reconstruct_3pc(&reconstructed, shares, &prime);
    assert(mpcf_eq(&reconstructed, &secret));
    PASS();
}

static void test_poly_eval(void) {
    TEST("polynomial evaluation (Horner)");
    mpc_field_element_t prime;
    mpcf_set_small_prime(&prime, 1009);

    /* P(x) = 5 + 3x + 2x^2 over GF(1009) */
    mpc_field_element_t coeffs[3];
    mpcf_from_uint64(&coeffs[0], 5, &prime);
    mpcf_from_uint64(&coeffs[1], 3, &prime);
    mpcf_from_uint64(&coeffs[2], 2, &prime);

    /* P(2) = 5 + 6 + 8 = 19 mod 1009 */
    mpc_field_element_t x, result, expected;
    mpcf_from_uint64(&x, 2, &prime);
    ss_poly_eval(&result, coeffs, 2, &x, &prime);
    mpcf_from_uint64(&expected, 19, &prime);
    assert(mpcf_eq(&result, &expected));
    PASS();
}

static void test_poly_add(void) {
    TEST("polynomial addition (homomorphic property)");
    mpc_field_element_t prime;
    mpcf_set_small_prime(&prime, 1009);

    /* A(x) = 10 + 2x, B(x) = 20 + 3x, A+B = 30 + 5x */
    mpc_field_element_t a[2], b[2], result[3];
    mpcf_from_uint64(&a[0], 10, &prime); mpcf_from_uint64(&a[1], 2, &prime);
    mpcf_from_uint64(&b[0], 20, &prime); mpcf_from_uint64(&b[1], 3, &prime);

    uint32_t deg = ss_poly_add(result, a, 1, b, 1, &prime);
    assert(deg == 1);
    mpc_field_element_t exp0, exp1;
    mpcf_from_uint64(&exp0, 30, &prime);
    mpcf_from_uint64(&exp1, 5, &prime);
    assert(mpcf_eq(&result[0], &exp0));
    assert(mpcf_eq(&result[1], &exp1));
    PASS();
}

static void test_poly_mul(void) {
    TEST("polynomial multiplication (degree growth)");
    mpc_field_element_t prime;
    mpcf_set_small_prime(&prime, 1009);

    /* A(x) = 2 + 1x, B(x) = 3 + 1x, A*B = 6 + 5x + 1x^2 */
    mpc_field_element_t a[2], b[2], result[4];
    mpcf_from_uint64(&a[0], 2, &prime); mpcf_from_uint64(&a[1], 1, &prime);
    mpcf_from_uint64(&b[0], 3, &prime); mpcf_from_uint64(&b[1], 1, &prime);

    uint32_t deg = ss_poly_mul(result, a, 1, b, 1, &prime);
    assert(deg == 2);
    mpc_field_element_t exp;
    mpcf_from_uint64(&exp, 6, &prime); assert(mpcf_eq(&result[0], &exp));
    mpcf_from_uint64(&exp, 5, &prime); assert(mpcf_eq(&result[1], &exp));
    mpcf_from_uint64(&exp, 1, &prime); assert(mpcf_eq(&result[2], &exp));
    PASS();
}

static void test_lagrange_coeffs(void) {
    TEST("Lagrange basis coefficients");
    mpc_field_element_t prime;
    mpcf_set_small_prime(&prime, 1009);

    mpc_field_element_t xs[3];
    mpcf_from_uint64(&xs[0], 1, &prime);
    mpcf_from_uint64(&xs[1], 2, &prime);
    mpcf_from_uint64(&xs[2], 3, &prime);

    mpc_lagrange_coeffs_t lambda;
    bool ok = ss_lagrange_coefficients(&lambda, xs, 3, true, &prime);
    assert(ok);

    /* Sum of lambda_i should be 1 (interpolation of constant 1) */
    mpc_field_element_t sum;
    mpcf_from_uint64(&sum, 0, &prime);
    for (uint32_t i = 0; i < 3; i++)
        mpcf_add(&sum, &sum, &lambda.coefficients[i], &prime);
    mpc_field_element_t one;
    mpcf_from_uint64(&one, 1, &prime);
    assert(mpcf_eq(&sum, &one));
    PASS();
}

int main(void) {
    printf("=== Secret Sharing Tests ===\n\n");
    test_shamir_share_reconstruct();
    test_shamir_privacy();
    test_verify_shares();
    test_additive_sharing();
    test_replicated_3pc();
    test_poly_eval();
    test_poly_add();
    test_poly_mul();
    test_lagrange_coeffs();
    printf("\n=== Results: %d/%d passed ===\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
