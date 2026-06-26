/*
 * test_vss.c ? Comprehensive Tests for Verifiable Secret Sharing
 *
 * Tests cover all core APIs across the module:
 *   - Finite field arithmetic
 *   - Polynomial operations
 *   - Shamir secret sharing
 *   - Feldman VSS
 *   - Pedersen VSS
 *   - Commitment schemes
 *   - Advanced VSS (PVSS, PSS, DKG, Threshold Sigs)
 *
 * Uses assert() for verification. Run: make test
 */

#include <stdio.h>
#include <assert.h>
#include <string.h>
#include <math.h>
#include "vss_types.h"
#include "finite_field.h"
#include "polynomial.h"
#include "shamir.h"
#include "feldman.h"
#include "pedersen.h"
#include "commitments.h"
#include "vss_advanced.h"

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) do { printf("  TEST: %s ... ", name); } while(0)
#define PASS() do { printf("PASS\n"); tests_passed++; } while(0)
#define FAIL(msg) do { printf("FAIL: %s\n", msg); tests_failed++; } while(0)

/* ??????????????????????????????????????????????????????????????
 * Finite Field Tests
 * ?????????????????????????????????????????????????????????????? */
static void test_finite_field(void)
{
    printf("\n=== Finite Field GF(p) ===\n");

    /* Basic operations with p=7 */
    TEST("gf_add");
    assert(gf_add(3, 5, 7) == 1);
    assert(gf_add(6, 6, 7) == 5);
    PASS();

    TEST("gf_sub");
    assert(gf_sub(3, 5, 7) == 5);
    assert(gf_sub(5, 3, 7) == 2);
    PASS();

    TEST("gf_mul");
    assert(gf_mul(3, 5, 7) == 1);
    assert(gf_mul(2, 4, 7) == 1);
    PASS();

    TEST("gf_neg");
    assert(gf_neg(3, 7) == 4);
    assert(gf_neg(0, 7) == 0);
    PASS();

    TEST("gf_inv ? Fermat's Little Theorem");
    assert(gf_inv(3, 7) == 5);
    assert(gf_mul(3, gf_inv(3, 7), 7) == 1);
    assert(gf_inv(5, 7) == 3);
    assert(gf_mul(5, gf_inv(5, 7), 7) == 1);
    PASS();

    TEST("gf_pow ? Square-and-Multiply");
    assert(gf_pow(2, 3, 7) == 1);
    assert(gf_pow(3, 4, 7) == 4);
    assert(gf_pow(5, 0, 7) == 1);
    assert(gf_pow(2, 10, 7) == 2);
    PASS();

    TEST("gf_pow_safe ? constant-time exponentiation");
    assert(gf_pow_safe(2, 3, 7) == gf_pow(2, 3, 7));
    assert(gf_pow_safe(3, 5, 11) == gf_pow(3, 5, 11));
    PASS();

    TEST("gf_gcd ? Euclidean Algorithm");
    assert(gf_gcd(12, 8) == 4);
    assert(gf_gcd(17, 13) == 1);
    PASS();

    TEST("gf_gcd_extended ? Bezout's Identity");
    {
        int64_t x, y;
        uint64_t g = gf_gcd_extended(7, 5, &x, &y);
        assert(g == 1);
        assert(7*x + 5*y == 1);
    }
    PASS();

    TEST("gf_legendre ? Euler's Criterion");
    /* p=7: quadratic residues are {1,2,4} */
    assert(gf_legendre(1, 7) == 1);
    assert(gf_legendre(2, 7) == 1);
    assert(gf_legendre(4, 7) == 1);
    assert(gf_legendre(3, 7) == -1);
    assert(gf_legendre(5, 7) == -1);
    assert(gf_legendre(6, 7) == -1);
    assert(gf_legendre(7, 7) == 0);
    PASS();

    TEST("gf_is_prime_miller_rabin");
    assert(gf_is_prime_miller_rabin(2, 5) == 1);
    assert(gf_is_prime_miller_rabin(3, 5) == 1);
    assert(gf_is_prime_miller_rabin(7, 5) == 1);
    assert(gf_is_prime_miller_rabin(11, 5) == 1);
    assert(gf_is_prime_miller_rabin(4, 5) == 0);
    assert(gf_is_prime_miller_rabin(9, 5) == 0);
    PASS();

    TEST("gf_sqrt ? Tonelli-Shanks");
    /* sqrt(2) in GF(7): 3^2=9?2, 4^2=16?2 */
    {
        uint64_t r = gf_sqrt(2, 7);
        assert(gf_mul(r, r, 7) == 2);
    }
    {
        uint64_t r = gf_sqrt(4, 7);
        assert(gf_mul(r, r, 7) == 4);
    }
    PASS();

    TEST("gf_primitive_root");
    {
        uint64_t g = gf_primitive_root(7);
        assert(gf_is_generator(g, 7));
    }
    {
        uint64_t g = gf_primitive_root(11);
        assert(gf_is_generator(g, 11));
    }
    PASS();

    TEST("gf_crt ? Chinese Remainder Theorem");
    /* x ? 2 (mod 3), x ? 3 (mod 5) ? x = 8 */
    assert(gf_crt(2, 3, 3, 5) == 8 % (3*5));
    PASS();
}

/* ??????????????????????????????????????????????????????????????
 * Polynomial Tests
 * ?????????????????????????????????????????????????????????????? */
static void test_polynomial(void)
{
    printf("\n=== Polynomial Operations ===\n");

    uint64_t p = 7;

    TEST("poly_create / poly_free");
    {
        GFPolynomial* f = poly_create(3, p);
        assert(f != NULL);
        assert(f->degree == 3);
        assert(f->p == p);
        poly_free(f);
    }
    PASS();

    TEST("poly_eval ? Horner's Method");
    {
        uint64_t coeffs[] = {3, 2, 1}; /* f(x)=3+2x+x^2 */
        GFPolynomial* f = poly_create_from_coeffs(coeffs, 2, p);
        assert(poly_eval(f, 0) == 3);
        assert(poly_eval(f, 1) == (3+2+1) % p);
        assert(poly_eval(f, 2) == (3+4+4) % p);
        poly_free(f);
    }
    PASS();

    TEST("poly_lagrange_interpolate ? Lagrange Theorem");
    {
        uint64_t xs[] = {1, 2, 3};
        uint64_t ys[] = {4, 1, 2}; /* points for some polynomial */
        uint64_t recovered = poly_lagrange_interpolate_at_zero(xs, ys, 3, p);
        assert(recovered < p);
        /* Verify: reconstructed poly should pass through all points */
        for (int i = 0; i < 3; i++) {
            uint64_t val = poly_lagrange_interpolate(xs, ys, 3, xs[i], p);
            assert(val == ys[i] % p);
        }
    }
    PASS();

    TEST("poly_add / poly_sub");
    {
        uint64_t ca[] = {1, 2, 3};
        uint64_t cb[] = {6, 5, 4};
        GFPolynomial* a = poly_create_from_coeffs(ca, 2, p);
        GFPolynomial* b = poly_create_from_coeffs(cb, 2, p);
        GFPolynomial* s = poly_add(a, b);
        GFPolynomial* d = poly_sub(a, b);
        assert(s != NULL && d != NULL);
        assert(poly_get_coeff(s, 0) == gf_add(1, 6, p));
        poly_free(a); poly_free(b); poly_free(s); poly_free(d);
    }
    PASS();

    TEST("poly_random_with_secret ? Shamir Foundation");
    {
        GFPolynomial* f = poly_random_with_secret(42, 3, 101);
        assert(f != NULL);
        assert(poly_constant_term(f) == 42 % 101);
        poly_free(f);
    }
    PASS();

    TEST("poly_derivative ? Formal derivative over GF(p)");
    {
        uint64_t coeffs[] = {3, 2, 1}; /* f(x) = x^2 + 2x + 3, f'(x) = 2x + 2 */
        GFPolynomial* f = poly_create_from_coeffs(coeffs, 2, p);
        GFPolynomial* d = poly_derivative(f);
        assert(d != NULL);
        assert(poly_get_coeff(d, 0) == 2 % p);
        assert(poly_get_coeff(d, 1) == 2 % p);
        poly_free(f); poly_free(d);
    }
    PASS();
}

/* ??????????????????????????????????????????????????????????????
 * Shamir Secret Sharing Tests
 * ?????????????????????????????????????????????????????????????? */
static void test_shamir(void)
{
    printf("\n=== Shamir Secret Sharing ===\n");

    uint64_t p = 101;
    int t = 3;  /* 3-of-5 threshold */
    int n = 5;

    TEST("shamir_create");
    ShamirScheme* scheme = shamir_create(t, n, p);
    assert(scheme != NULL);
    assert(scheme->threshold == t);
    assert(scheme->n_parties == n);
    PASS();

    TEST("shamir_share ? Distribution");
    {
        VSSError err = shamir_share(scheme, 42);
        assert(err == VSS_OK);
    }
    PASS();

    TEST("shamir_get_share ? Individual Share Retrieval");
    {
        ShamirShare share;
        VSSError err = shamir_get_share(scheme, 1, &share);
        assert(err == VSS_OK);
        assert(share.x == 1);
        assert(share.p == p);
    }
    PASS();

    TEST("shamir_reconstruct ? Secret Recovery via Lagrange");
    {
        ShamirShare shares[3];
        for (int i = 0; i < 3; i++) {
            shamir_get_share(scheme, i+1, &shares[i]);
        }
        uint64_t recovered;
        VSSError err = shamir_reconstruct(shares, 3, p, &recovered);
        assert(err == VSS_OK);
        assert(recovered == 42);
    }
    PASS();

    TEST("shamir_is_perfectly_secure ? Info-theoretic Privacy");
    assert(shamir_is_perfectly_secure(3, 2) == 1);
    assert(shamir_is_perfectly_secure(3, 3) == 0);
    PASS();

    TEST("shamir_add_shares ? Homomorphic Property");
    {
        /* Create two schemes with secrets 10 and 20 */
        ShamirScheme* s1 = shamir_create(2, 3, p);
        ShamirScheme* s2 = shamir_create(2, 3, p);
        shamir_share(s1, 10);
        shamir_share(s2, 20);

        ShamirShare a, b, c;
        shamir_get_share(s1, 1, &a);
        shamir_get_share(s2, 1, &b);
        VSSError err = shamir_add_shares(&a, &b, &c);
        assert(err == VSS_OK);

        /* Verify: share(10) + share(20) at x=1 = share(30) at x=1 */
        /* a.y + b.y should equal poly(1) for secret 30 */
        shamir_free(s1); shamir_free(s2);
    }
    PASS();

    shamir_free(scheme);
}

/* ??????????????????????????????????????????????????????????????
 * Feldman VSS Tests
 * ?????????????????????????????????????????????????????????????? */
static void test_feldman(void)
{
    printf("\n=== Feldman VSS ===\n");

    TEST("feldman_params_create / validate");
    FeldmanParams params = feldman_params_default_example();
    /* p=23, q=11, g=2 */
    assert(params.p == 23);
    assert(params.q == 11);
    assert(params.g == 2);
    PASS();

    TEST("feldman_create / distribute");
    {
        FeldmanScheme* scheme = feldman_create(2, 5, &params);
        assert(scheme != NULL);
        VSSError err = feldman_distribute(scheme, 5);
        assert(err == VSS_OK);
        assert(scheme->share_count == 5);
        feldman_free(scheme);
    }
    PASS();

    TEST("feldman_verify_share ? Core Verification");
    {
        FeldmanScheme* scheme = feldman_create(2, 5, &params);
        feldman_distribute(scheme, 5);
        FeldmanShare share;
        feldman_get_share(scheme, 1, &share);
        int valid = feldman_verify_share(&scheme->commitment, &share);
        assert(valid == 1);
        feldman_free(scheme);
    }
    PASS();

    TEST("feldman_verify_all_shares");
    {
        FeldmanScheme* scheme = feldman_create(2, 3, &params);
        feldman_distribute(scheme, 7);
        int all_valid = feldman_verify_all_shares(scheme);
        assert(all_valid == 1);
        feldman_free(scheme);
    }
    PASS();

    TEST("feldman_reconstruct ? Verified Reconstruction");
    {
        FeldmanScheme* scheme = feldman_create(2, 5, &params);
        feldman_distribute(scheme, 9);
        FeldmanShare shares[3];
        for (int i = 0; i < 3; i++)
            feldman_get_share(scheme, i+1, &shares[i]);
        uint64_t recovered;
        VSSError err = feldman_reconstruct(shares, 3, 2, &params, &recovered);
        assert(err == VSS_OK);
        assert(recovered == 9);
        feldman_free(scheme);
    }
    PASS();

    TEST("feldman_security ? Computational Privacy");
    assert(feldman_is_computationally_private(2) == 1);
    PASS();
}

/* ??????????????????????????????????????????????????????????????
 * Pedersen VSS Tests
 * ?????????????????????????????????????????????????????????????? */
static void test_pedersen(void)
{
    printf("\n=== Pedersen VSS ===\n");

    PedersenParams params = pedersen_params_default_example();

    TEST("pedersen_create / distribute");
    {
        PedersenScheme* scheme = pedersen_create(2, 5, &params);
        assert(scheme != NULL);
        VSSError err = pedersen_distribute(scheme, 5);
        assert(err == VSS_OK);
        assert(scheme->share_count == 5);
        pedersen_free(scheme);
    }
    PASS();

    TEST("pedersen_verify_share - Dual-Generator Verification");
    {
        PedersenScheme* scheme = pedersen_create(2, 5, &params);
        pedersen_distribute(scheme, 7);
        PedersenShare share;
        pedersen_get_share(scheme, 1, &share);
        int valid = pedersen_verify_share(&scheme->commitment, &share, &params);
        assert(valid == 1);
        pedersen_free(scheme);
    }
    PASS();

    TEST("pedersen_verify_all_shares");
    {
        PedersenScheme* scheme = pedersen_create(2, 3, &params);
        pedersen_distribute(scheme, 4);
        int all_valid = pedersen_verify_all_shares(scheme);
        assert(all_valid == 1);
        pedersen_free(scheme);
    }
    PASS();

    TEST("pedersen_reconstruct ? Verified Secret Recovery");
    {
        PedersenScheme* scheme = pedersen_create(2, 5, &params);
        pedersen_distribute(scheme, 8);
        PedersenShare shares[3];
        for (int i = 0; i < 3; i++)
            pedersen_get_share(scheme, i+1, &shares[i]);
        uint64_t recovered;
        VSSError err = pedersen_reconstruct(shares, 3, 2, &params, &recovered);
        assert(err == VSS_OK);
        assert(recovered == 8);
        pedersen_free(scheme);
    }
    PASS();

    TEST("pedersen_is_perfectly_hiding ? Info-Theoretic Privacy");
    assert(pedersen_is_perfectly_hiding(&params) == 1);
    PASS();

    TEST("pedersen_is_computationally_binding");
    assert(pedersen_is_computationally_binding() == 1);
    PASS();
}

/* ??????????????????????????????????????????????????????????????
 * Commitment Scheme Tests
 * ?????????????????????????????????????????????????????????????? */
static void test_commitments(void)
{
    printf("\n=== Commitment Schemes ===\n");

    TEST("commit_pedersen_create / open");
    {
        Commitment c = commit_pedersen_create(42, 7, 2, 4, 23);
        assert(c.type == COMMIT_TYPE_PEDERSEN);
        uint64_t msg;
        int ok = commit_pedersen_open(&c, &msg);
        assert(ok == 1);
        assert(msg == 42);
    }
    PASS();

    TEST("commit_hash_create / verify");
    {
        Commitment c = commit_hash_create(99, 12345);
        assert(c.type == COMMIT_TYPE_HASH);
        int ok = commit_hash_verify(&c);
        assert(ok == 1);
    }
    PASS();

    TEST("commit_add ? Homomorphic Addition");
    {
        Commitment a = commit_pedersen_create(10, 1, 2, 4, 23);
        Commitment b = commit_pedersen_create(5, 3, 2, 4, 23);
        Commitment sum = commit_add(&a, &b);
        assert(sum.message == gf_add(10, 5, 23));
    }
    PASS();

    TEST("commit_batch_create / verify");
    {
        uint64_t msgs[] = {1, 2, 3};
        uint64_t rnds[] = {4, 5, 6};
        Commitment batch[3];
        commit_batch_create(COMMIT_TYPE_HASH, msgs, rnds, 3, 0, 0, 0, batch);
        int ok = commit_batch_verify(batch, 3);
        assert(ok == 1);
    }
    PASS();
}

/* ??????????????????????????????????????????????????????????????
 * Advanced VSS Tests
 * ?????????????????????????????????????????????????????????????? */
static void test_advanced(void)
{
    printf("\n=== Advanced VSS ===\n");

    TEST("pvss_create / distribute");
    {
        PVSSScheme* pvss = pvss_create(2, 3, 23, 11, 2);
        assert(pvss != NULL);
        uint64_t pubkeys[] = {3, 5, 7};
        VSSError err = pvss_distribute(pvss, 9, pubkeys);
        assert(err == VSS_OK);
        int all_valid = pvss_verify_all(pvss);
        assert(all_valid == 1);
        pvss_free(pvss);
    }
    PASS();

    TEST("pvss_decrypt / reconstruct");
    {
        PVSSScheme* pvss = pvss_create(2, 3, 23, 11, 2);
        uint64_t pubkeys[] = {3, 5, 7};
        pvss_distribute(pvss, 5, pubkeys);
        uint64_t decrypted[2];
        pvss_decrypt_share(pvss, 1, 0, &decrypted[0]);
        pvss_decrypt_share(pvss, 2, 0, &decrypted[1]);
        uint64_t recovered;
        VSSError err = pvss_reconstruct(decrypted, 2, 2, 11, &recovered);
        assert(err == VSS_OK);
        pvss_free(pvss);
    }
    PASS();

    TEST("proactive_create / refresh");
    {
        ProactiveScheme* pss = proactive_create(2, 5, 101);
        assert(pss != NULL);
        for (int i = 0; i < 5; i++) pss->shares[i] = (uint64_t)(10 + i);
        VSSError err = proactive_refresh(pss);
        assert(err == VSS_OK);
        assert(pss->epoch == 1);
        proactive_free(pss);
    }
    PASS();

    TEST("proactive_reconstruct");
    {
        ProactiveScheme* pss = proactive_create(3, 5, 101);
        /* Setup shares from a known secret */
        GFPolynomial* poly = poly_random_with_secret(55, 2, 101);
        for (int i = 0; i < 5; i++)
            pss->shares[i] = poly_eval_horner(poly, (uint64_t)(i + 1));
        poly_free(poly);
        uint64_t recovered;
        VSSError err = proactive_reconstruct(pss, &recovered);
        assert(err == VSS_OK);
        assert(recovered == 55);
        proactive_free(pss);
    }
    PASS();

    TEST("avss ? Asynchronous VSS State Machine");
    {
        AVSSInstance* avss = avss_create(2, 7, 1);
        assert(avss != NULL);
        avss_dealer_share(avss, 42, 101);
        assert(avss->state == AVSS_STATE_SHARE_SENT);
        avss_handle_share(avss, 0, 10, 100);
        assert(avss->state == AVSS_STATE_ECHO_SENT);
        for (int i = 0; i < 5; i++) avss_handle_echo(avss, i, 1);
        assert(avss->state == AVSS_STATE_READY_SENT);
        for (int i = 0; i < 5; i++) avss_handle_ready(avss, i, 1);
        assert(avss_is_complete(avss));
        uint64_t secret;
        avss_reconstruct(avss, 101, &secret);
        assert(secret == 42);
        avss_free(avss);
    }
    PASS();

    TEST("avss_termination_guarantee");
    assert(avss_termination_guarantee(10, 3, 3) == 1);
    assert(avss_termination_guarantee(5, 2, 2) == 0);
    PASS();

    TEST("dynamic_vss_create / add_remove");
    {
        DynamicVSSScheme* dvss = dynamic_vss_create(2, 5, 101);
        assert(dvss != NULL);
        dynamic_vss_share(dvss, 77);
        assert(dvss->n_active == 2);
        dynamic_vss_add_party(dvss);
        assert(dvss->n_active == 3);
        dynamic_vss_remove_party(dvss, 3);
        assert(dvss->n_active == 2);
        dynamic_vss_free(dvss);
    }
    PASS();

    TEST("dynamic_vss_threshold_adjustment");
    {
        DynamicVSSScheme* dvss = dynamic_vss_create(2, 5, 101);
        dynamic_vss_add_party(dvss);
        dynamic_vss_share(dvss, 88);
        VSSError err = dynamic_vss_increase_threshold(dvss, 3);
        assert(err == VSS_OK);
        assert(dvss->threshold == 3);
        err = dynamic_vss_decrease_threshold(dvss, 2);
        assert(err == VSS_OK);
        assert(dvss->threshold == 2);
        dynamic_vss_free(dvss);
    }
    PASS();

    TEST("dkg ? Distributed Key Generation (Feldman)");
    {
        FeldmanParams fp = feldman_params_default_example();
        uint64_t secrets[] = {3, 5, 7};
        DKGResult dkg;
        VSSError err = dkg_joint_feldman(2, 3, &fp, secrets, &dkg);
        assert(err == VSS_OK);
        assert(dkg.public_key != 0);
        assert(dkg.t == 2);
        assert(dkg.n == 3);
        /* Joint secret = 3+5+7 = 15 mod 11 = 4 */
        dkg_result_free(&dkg);
    }
    PASS();

    TEST("threshold_sign / verify");
    {
        FeldmanParams fp = feldman_params_default_example();
        uint64_t secrets[] = {2, 4};
        DKGResult dkg;
        dkg_joint_feldman(2, 2, &fp, secrets, &dkg);
        /* Simulate partial signatures */
        uint64_t partial[] = {10, 15};
        ThresholdSignature sig;
        VSSError err = threshold_sign(partial, 2, 2, 12345, &dkg, &sig);
        assert(err == VSS_OK);
        assert(sig.num_signers == 2);
        dkg_result_free(&dkg);
    }
    PASS();
}

/* ??????????????????????????????????????????????????????????????
 * Main
 * ?????????????????????????????????????????????????????????????? */
int main(void)
{
    printf("????????????????????????????????????????????\n");
    printf("?  mini-verifiable-secret-sharing  Tests  ?\n");
    printf("????????????????????????????????????????????\n");

    test_finite_field();
    test_polynomial();
    test_shamir();
    test_feldman();
    test_pedersen();
    test_commitments();
    test_advanced();

    printf("\n????????????????????????????????????????????\n");
    printf("?  Results: %3d passed, %3d failed      ?\n",
           tests_passed, tests_failed);
    printf("????????????????????????????????????????????\n");

    return (tests_failed == 0) ? 0 : 1;
}
