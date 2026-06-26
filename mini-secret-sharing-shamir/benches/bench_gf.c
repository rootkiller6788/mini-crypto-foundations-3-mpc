/* bench_gf.c - Benchmark GF(p) arithmetic */
#include "gf_poly.h"
#include <stdio.h>
#include <time.h>

int main(void) {
    GFPrime p = 2147483647; /* 2^31 - 1, Mersenne prime */
    printf("Benchmarking GF(%llu) operations\n", (unsigned long long)p);
    int n = 1000000;
    clock_t t;

    t = clock();
    GFElem acc = 1;
    for (int i = 0; i < n; i++) acc = gf_add(acc, i % p, p);
    printf("gf_add x%d: %.2f ms\n", n, 1000.0*(clock()-t)/CLOCKS_PER_SEC);

    t = clock();
    acc = 1;
    for (int i = 1; i < n; i++) acc = gf_mul(acc, (i % (p-1)) + 1, p);
    printf("gf_mul x%d: %.2f ms\n", n, 1000.0*(clock()-t)/CLOCKS_PER_SEC);

    t = clock();
    for (int i = 0; i < n/1000; i++) gf_inv((i % (p-1)) + 1, p);
    printf("gf_inv x%d: %.2f ms\n", n/1000, 1000.0*(clock()-t)/CLOCKS_PER_SEC);

    printf("Done.\n");
    return 0;
}
