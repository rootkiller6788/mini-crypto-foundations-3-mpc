/* example_threshold.c - Threshold property demonstration */
#include "shamir.h"
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    printf("=== Threshold Property ===\n");
    ShamirParams p; shamir_params_init(&p, 3, 5, 257);
    GFElem secret = 100;
    Share *s = shamir_deal(&p, secret);
    printf("Secret=%llu, need %d/\n", (unsigned long long)secret, p.threshold);
    printf("%d shares to reconstruct:\n\n", p.threshold);
    int i;
    for (i = 1; i <= p.n_shares; i++) {
        Share sub[5]; int j;
        for (j = 0; j < i && j < 5; j++) sub[j] = s[j];
        if (i >= p.threshold) {
            GFElem rec = shamir_reconstruct(&p, sub);
            printf("  %d shares -> recovered %llu %s\n",
                   i, (unsigned long long)rec, rec == secret ? "OK" : "FAIL");
        } else {
            printf("  %d shares -> NOT ENOUGH (need %d)\n", i, p.threshold);
        }
    }
    free(s);
    return 0;
}
