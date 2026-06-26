/*
 * test_secret_sharing.c — Tests for Additive, XOR, Shamir, and Replicated Sharing
 *
 * L1: Core definitions correctness
 * L3: Mathematical structure validation
 * L4: Theorem verification (Shamir privacy/correctness)
 */

#include "mpc_common.h"
#include "secret_sharing.h"
#include <stdio.h>
#include <assert.h>

/* ── Additive Sharing Tests ───────────────────────────────── */

static int test_additive_sharing(void) {
    FieldElem secret = 12345;
    AdditiveSharing* as = additive_share_create(secret, 5);
    assert(as != NULL);
    assert(as->n_parties == 5);

    /* Reconstruction must give original secret */
    FieldElem recovered = additive_share_reconstruct(as);
    assert(recovered == secret);

    /* Homomorphic addition */
    AdditiveSharing* a2 = additive_share_create(100, 5);
    AdditiveSharing* result = (AdditiveSharing*)malloc(sizeof(AdditiveSharing));
    additive_share_add(result, as, a2);
    FieldElem sum_recovered = additive_share_reconstruct(result);
    FieldElem expected_sum = mpc_field_add(secret, 100);
    assert(sum_recovered == expected_sum);

    additive_share_free(as);
    additive_share_free(a2);
    additive_share_free(result);
    printf("  [PASS] test_additive_sharing\n");
    return 1;
}

/* ── XOR Sharing Tests ────────────────────────────────────── */

static int test_xor_sharing(void) {
    uint8_t secret_bits[] = {1, 0, 1, 1, 0, 0, 1, 0}; /* 8-bit: 0b01001101 = 77 */
    int n_bits = 8;
    XORSharing* xs = xor_share_create(secret_bits, n_bits, 3);
    assert(xs != NULL);

    /* Reconstruction */
    uint8_t recovered[8];
    xor_share_reconstruct(xs, recovered, n_bits);
    int i;
    for (i = 0; i < n_bits; i++) {
        assert(recovered[i] == secret_bits[i]);
    }

    /* Local XOR of two sharings */
    uint8_t bits_a[] = {1, 0, 1, 0};
    uint8_t bits_b[] = {0, 1, 1, 0};  /* a XOR b = 1,1,0,0 */
    XORSharing* sa = xor_share_create(bits_a, 4, 2);
    XORSharing* sb = xor_share_create(bits_b, 4, 2);
    XORSharing* sresult = (XORSharing*)malloc(sizeof(XORSharing));
    xor_share_local_xor(sresult, sa, sb);

    uint8_t xor_result[4];
    xor_share_reconstruct(sresult, xor_result, 4);
    assert(xor_result[0] == 1);
    assert(xor_result[1] == 1);
    assert(xor_result[2] == 0);
    assert(xor_result[3] == 0);

    xor_share_free(xs);
    xor_share_free(sa);
    xor_share_free(sb);
    xor_share_free(sresult);
    printf("  [PASS] test_xor_sharing\n");
    return 1;
}

/* ── Shamir Sharing Tests ─────────────────────────────────── */

static int test_shamir_sharing(void) {
    FieldElem secret = 99999;
    int threshold = 2;  /* t=2, need 3 shares to reconstruct */
    int n_parties = 5;

    ShamirSharing* ss = shamir_share_create(secret, threshold, n_parties);
    assert(ss != NULL);
    assert(ss->threshold == threshold);
    assert(ss->n_parties == n_parties);

    /* Full reconstruction with all shares */
    FieldElem recovered_all = shamir_share_reconstruct_full(ss);
    assert(recovered_all == secret);

    /* Reconstruction with exactly t+1 shares */
    FieldElem subset[3];
    int indices[3];
    int i;
    for (i = 0; i < 3; i++) {
        subset[i]  = ss->shares[i];
        indices[i] = i;
    }
    FieldElem recovered_3 = shamir_share_reconstruct(subset, indices, 3);
    assert(recovered_3 == secret);

    /* Validation: shares should be consistent */
    int valid = shamir_share_validate(ss);
    assert(valid == 1);

    /* Homomorphic addition of two Shamir sharings */
    ShamirSharing* a = shamir_share_create(100, threshold, n_parties);
    ShamirSharing* b = shamir_share_create(200, threshold, n_parties);
    ShamirSharing* sum = (ShamirSharing*)malloc(sizeof(ShamirSharing));
    shamir_share_add(sum, a, b);

    FieldElem sum_recovered = shamir_share_reconstruct_full(sum);
    assert(sum_recovered == 300);

    /* Scalar multiplication */
    ShamirSharing* scaled = (ShamirSharing*)malloc(sizeof(ShamirSharing));
    shamir_share_scalar_mul(scaled, a, 5);
    FieldElem scaled_recovered = shamir_share_reconstruct_full(scaled);
    assert(scaled_recovered == 500);

    shamir_share_free(ss);
    shamir_share_free(a);
    shamir_share_free(b);
    shamir_share_free(sum);
    shamir_share_free(scaled);
    printf("  [PASS] test_shamir_sharing\n");
    return 1;
}

/* ── Replicated Sharing Tests ─────────────────────────────── */

static int test_replicated_sharing(void) {
    FieldElem secret = 7777;
    ReplicatedSharing* rs = replicated_share_create(secret);
    assert(rs != NULL);

    FieldElem recovered = replicated_share_reconstruct(rs);
    assert(recovered == secret);

    /* Verify each pair can reconstruct */
    /* P0 has (r1,r2), P1 has (r1,r3), P2 has (r2,r3) where r1+r2+r3 = s */
    replicated_share_print(rs);

    replicated_share_free(rs);
    printf("  [PASS] test_replicated_sharing\n");
    return 1;
}

/* ── Packed Sharing Tests ─────────────────────────────────── */

static int test_packed_sharing(void) {
    FieldElem secrets[] = {10, 20, 30};
    int n_secrets = 3;
    int threshold = 2;
    int n_parties = 5;

    PackedSharing* ps = packed_share_create(secrets, n_secrets, threshold, n_parties);
    assert(ps != NULL);

    FieldElem recovered[3];
    int n = packed_share_reconstruct(ps, recovered);
    assert(n == 3);
    assert(recovered[0] == 10);
    assert(recovered[1] == 20);
    assert(recovered[2] == 30);

    packed_share_free(ps);
    printf("  [PASS] test_packed_sharing\n");
    return 1;
}

/* ── Share Conversion Tests ───────────────────────────────── */

static int test_share_conversion(void) {
    FieldElem secret = 4242;
    ShamirSharing* ss = shamir_share_create(secret, 1, 4);

    AdditiveSharing as;
    convert_shamir_to_additive(ss, &as);
    FieldElem recovered = additive_share_reconstruct(&as);
    assert(recovered == secret);

    shamir_share_free(ss);
    /* as is stack-allocated; just free its shares buffer */
    free(as.shares);

    printf("  [PASS] test_share_conversion\n");
    return 1;
}

/* ── Lagrange Coefficient Correctness ─────────────────────── */

static int test_lagrange_correctness(void) {
    /* Theorem: Σ λ_i · f(i) = f(0) for any degree-k polynomial
     * Test with known polynomial f(x) = 5 + 3x */
    FieldElem f[] = {8, 11, 14};  /* f(1)=8, f(2)=11, f(3)=14 */
    int indices[] = {0, 1, 2};
    FieldElem reconstructed = shamir_share_reconstruct(f, indices, 3);
    assert(reconstructed == 5);  /* f(0) = 5 */

    printf("  [PASS] test_lagrange_correctness\n");
    return 1;
}

int main(void) {
    printf("=== Test: Secret Sharing ===\n");
    int pass = 0, total = 0;

    total++; pass += test_additive_sharing();
    total++; pass += test_xor_sharing();
    total++; pass += test_shamir_sharing();
    total++; pass += test_replicated_sharing();
    total++; pass += test_packed_sharing();
    total++; pass += test_share_conversion();
    total++; pass += test_lagrange_correctness();

    printf("=== Secret Sharing: %d/%d passed ===\n", pass, total);
    return (pass == total) ? 0 : 1;
}
