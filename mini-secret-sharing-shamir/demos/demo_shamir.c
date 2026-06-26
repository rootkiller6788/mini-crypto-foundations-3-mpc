/* demo_shamir.c - Shamir Secret Sharing demonstration */
#include "shamir.h"
#include "lagrange.h"
#include "threshold.h"
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    printf("\n");
    printf("  ========================================\n");
    printf("    Shamir Secret Sharing Demo\n");
    printf("  ========================================\n\n");
    ShamirParams params;
    shamir_params_init(&params, 3, 5, 257);
    printf("Configuration: (%d,%d)-threshold over GF(%llu)\n",
           params.threshold, params.n_shares, (unsigned long long)params.prime);
    printf("Security: %d bits (perfect secrecy)\n\n",
           shamir_security_bits(&params));
    printf("--- Deal Phase ---\n");
    GFElem secret = 42;
    Share *shares = shamir_deal(&params, secret);
    printf("Secret: %llu\n", (unsigned long long)secret);
    printf("Polynomial: f(x) = %llu + a1*x + a2*x^2\n", (unsigned long long)secret);
    printf("Shares distributed to 5 participants:\n");
    shamir_print_shares(shares, params.n_shares);
    printf("\n--- Reconstruction Phase ---\n");
    printf("Any 3 shares can recover the secret:\n");
    Share recon[3] = {shares[0], shares[2], shares[4]};
    printf("Using shares from participants {1,3,5}:\n");
    GFElem recovered = shamir_reconstruct(&params, recon);
    printf("  Recovered: %llu -> %s\n",
           (unsigned long long)recovered,
           recovered == secret ? "SUCCESS" : "FAIL");
    printf("\n--- Security Property ---\n");
    printf("With only 2 shares, all secrets equally likely:\n");
    Share partial[2] = {shares[0], shares[1]};
    printf("  Given shares from {1,2}, candidate secret=100:\n");
    GFElem ms = shamir_find_missing_share(&params, partial, 2, 100, shares[2].x);
    printf("  Missing share for consistency: %llu\n", (unsigned long long)ms);
    printf("  Candidate secret=200:\n");
    ms = shamir_find_missing_share(&params, partial, 2, 200, shares[2].x);
    printf("  Missing share for consistency: %llu\n", (unsigned long long)ms);
    printf("  Both are equally valid - perfect secrecy!\n");
    printf("\n--- Access Structure ---\n");
    printf("Minimal qualified sets: C(%d,%d) = %d\n",
           params.n_shares, params.threshold,
           threshold_count_minimal_sets(params.n_shares, params.threshold));
    free(shares);
    printf("\nDemo complete.\n");
    return 0;
}
