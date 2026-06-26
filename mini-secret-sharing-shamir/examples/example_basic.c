/* example_basic.c - Basic Shamir Secret Sharing demo */
#include "shamir.h"
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    printf("=== Shamir (3,5)-Threshold Secret Sharing ===\n");
    ShamirParams params;
    shamir_params_init(&params, 3, 5, 257);
    GFElem secret = 42;
    Share *shares = shamir_deal(&params, secret);
    printf("Secret: %llu\n", (unsigned long long)secret);
    printf("Shares:\n");
    shamir_print_shares(shares, params.n_shares);
    Share recon[3] = {shares[0], shares[2], shares[4]};
    GFElem rec = shamir_reconstruct(&params, recon);
    printf("Recovered: %llu -> %s\n",
           (unsigned long long)rec, rec == secret ? "OK" : "FAIL");
    printf("KGH bound: |share|=|secret|=%d bits (optimal)\n",
           shamir_share_size_bits(&params));
    free(shares);
    return 0;
}
