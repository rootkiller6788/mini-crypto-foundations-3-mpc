/* bench_shamir.c - Benchmark Shamir secret sharing */
#include "shamir.h"
#include <stdio.h>
#include <time.h>

int main(void) {
    ShamirParams p; shamir_params_init(&p, 5, 10, 2147483647);
    printf("Shamir (%d,%d) over GF(%llu)\n", p.threshold, p.n_shares, (unsigned long long)p.prime);
    int n = 10000;
    clock_t t = clock();
    for (int i = 0; i < n; i++) {
        Share *s = shamir_deal(&p, 42);
        shamir_reconstruct(&p, s);
        free(s);
    }
    printf("deal+reconstruct x%d: %.2f ms\n", n, 1000.0*(clock()-t)/CLOCKS_PER_SEC);
    printf("Per operation: %.2f us\n", 1000000.0*(clock()-t)/CLOCKS_PER_SEC/n/2);
    return 0;
}
