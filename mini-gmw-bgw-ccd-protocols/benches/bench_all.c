/*
 * bench_all.c — Performance benchmarks for GMW, BGW, CCD protocols
 *
 * Measures:
 *   - Field operation throughput
 *   - Secret sharing latency
 *   - Circuit evaluation speed
 *   - Beaver triple generation rate
 *
 * Reference: Cramer, Damgård, Nielsen (2015) §1.4 on complexity metrics
 */

#include "mpc_common.h"
#include "secret_sharing.h"
#include "gmw_protocol.h"
#include "bgw_protocol.h"
#include <stdio.h>
#include <time.h>
#include <assert.h>

#define BENCH_ITER 10000

static double get_time_sec(void) {
    return (double)clock() / (double)CLOCKS_PER_SEC;
}

static void bench_field_ops(void) {
    printf("--- Field Operations (%d iterations) ---\n", BENCH_ITER);
    double start, elapsed;
    volatile FieldElem x = 0;

    start = get_time_sec();
    int i;
    for (i = 0; i < BENCH_ITER; i++) {
        x = mpc_field_add(mpc_field_random(), mpc_field_random());
    }
    elapsed = get_time_sec() - start;
    printf("  ADD:  %8.3f ns/op\n", (elapsed / BENCH_ITER) * 1e9);

    start = get_time_sec();
    for (i = 0; i < BENCH_ITER; i++) {
        x = mpc_field_mul(mpc_field_random(), mpc_field_random());
    }
    elapsed = get_time_sec() - start;
    printf("  MUL:  %8.3f ns/op\n", (elapsed / BENCH_ITER) * 1e9);

    start = get_time_sec();
    for (i = 0; i < BENCH_ITER / 100; i++) {
        x = mpc_field_inv(mpc_field_random() | 1);
    }
    elapsed = get_time_sec() - start;
    printf("  INV:  %8.3f ns/op\n", (elapsed / (BENCH_ITER / 100)) * 1e9);
    (void)x;
}

static void bench_secret_sharing(void) {
    printf("--- Secret Sharing (%d iterations) ---\n", BENCH_ITER / 10);
    double start, elapsed;
    FieldElem secret = 1234567;

    start = get_time_sec();
    int i;
    for (i = 0; i < BENCH_ITER / 10; i++) {
        AdditiveSharing* as = additive_share_create(secret, 10);
        additive_share_free(as);
    }
    elapsed = get_time_sec() - start;
    printf("  Additive (n=10):     %8.3f us/op\n", (elapsed / (BENCH_ITER / 10)) * 1e6);

    start = get_time_sec();
    for (i = 0; i < BENCH_ITER / 100; i++) {
        ShamirSharing* ss = shamir_share_create(secret, 3, 10);
        FieldElem recovered = shamir_share_reconstruct_full(ss);
        assert(recovered == secret);
        shamir_share_free(ss);
    }
    elapsed = get_time_sec() - start;
    printf("  Shamir (t=3,n=10):   %8.3f us/op\n", (elapsed / (BENCH_ITER / 100)) * 1e6);

    uint8_t bits[1] = {1};
    start = get_time_sec();
    for (i = 0; i < BENCH_ITER / 10; i++) {
        XORSharing* xs = xor_share_create(bits, 1, 5);
        xor_share_free(xs);
    }
    elapsed = get_time_sec() - start;
    printf("  XOR (n=5):           %8.3f us/op\n", (elapsed / (BENCH_ITER / 10)) * 1e6);
}

static void bench_beaver_triples(void) {
    printf("--- Beaver Triples (%d iterations) ---\n", BENCH_ITER);
    double start = get_time_sec();
    int i;
    for (i = 0; i < BENCH_ITER; i++) {
        extern CCDBeaverTriple ccd_beaver_triple_generate(void);
        CCDBeaverTriple bt = ccd_beaver_triple_generate();
        /* Verify consistency */
        assert(mpc_field_mul(bt.a, bt.b) == bt.c);
    }
    double elapsed = get_time_sec() - start;
    printf("  Generate+Verify:     %8.3f ns/op\n", (elapsed / BENCH_ITER) * 1e9);
}

static void bench_protocol_comparison(void) {
    printf("--- Protocol Theoretical Comparison ---\n");
    printf("  Configuration: n=5, t=2\n\n");
    printf("  %-20s %-15s %-15s %-15s\n", "Protocol", "Security", "Semi/Mal", "Cost/MULT");
    printf("  --------------------------------------------------------------------\n");
    printf("  %-20s %-15s %-15s %-15s\n", "GMW", "Computational", "Semi-Honest", "1 OT");
    printf("  %-20s %-15s %-15s %-15s\n", "GMW+CCD", "Computational", "Malicious", "~3× GMW");
    printf("  %-20s %-15s %-15s %-15s\n", "BGW", "Info-Theoretic", "Semi-Honest", "O(n²) gf-ops");
    printf("  %-20s %-15s %-15s %-15s\n", "BGW+VSS", "Info-Theoretic", "Malicious", "O(n³) gf-ops");
    printf("  %-20s %-15s %-15s %-15s\n", "SPDZ", "Computational", "Malicious", "O(1) online");
}

int main(void) {
    printf("=== MPC Protocol Benchmarks ===\n\n");
    bench_field_ops();
    printf("\n");
    bench_secret_sharing();
    printf("\n");
    bench_beaver_triples();
    printf("\n");
    bench_protocol_comparison();
    printf("\nDone.\n");
    return 0;
}
