/*
 * example_shamir.c ? Shamir Secret Sharing End-to-End Demo
 *
 * Demonstrates the complete workflow:
 *   1. Setup: Choose threshold (t=3), number of parties (n=5), prime (p=101)
 *   2. Share: Dealer picks secret=42 and distributes shares
 *   3. Verify: Check that any t=3 shares can reconstruct secret
 *   4. Security: Show that t-1=2 shares reveal nothing
 *
 * Knowledge: L1 Secret sharing, L2 Threshold, L5 Lagrange interpolation
 * Reference: Shamir, "How to Share a Secret", CACM 1979
 */

#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include "shamir.h"
#include "polynomial.h"
#include "finite_field.h"

int main(void)
{
    printf("????????????????????????????????????????????????????????\n");
    printf("?   Shamir Secret Sharing ? Full Demonstration       ?\n");
    printf("?   t=3 of n=5 threshold scheme over GF(101)         ?\n");
    printf("????????????????????????????????????????????????????????\n\n");

    uint64_t p = 101;
    int t = 3, n = 5;
    uint64_t secret = 42;

    /* ?? Step 1: Create scheme and distribute ?? */
    printf("Step 1: Creating %d-of-%d threshold scheme over GF(%llu)...\n",
           t, n, (unsigned long long)p);
    ShamirScheme* scheme = shamir_create(t, n, p);
    assert(scheme != NULL);

    printf("Step 2: Dealer shares secret = %llu\n",
           (unsigned long long)secret);
    VSSError err = shamir_share(scheme, secret);
    assert(err == VSS_OK);

    shamir_print_scheme(scheme);

    /* ?? Step 3: Display all shares ?? */
    printf("\nStep 3: All %d shares:\n", n);
    for (int i = 1; i <= n; i++) {
        ShamirShare share;
        shamir_get_share(scheme, i, &share);
        printf("  Party %d: ", i);
        shamir_print_share(&share);
    }

    /* ?? Step 4: Reconstruct with exactly t shares ?? */
    printf("\nStep 4: Reconstructing secret with t=%d shares...\n", t);
    ShamirShare recon_shares[3];
    for (int i = 0; i < t; i++) {
        shamir_get_share(scheme, i + 1, &recon_shares[i]);
    }
    uint64_t recovered;
    err = shamir_reconstruct(recon_shares, t, p, &recovered);
    printf("  Recovered secret: %llu\n", (unsigned long long)recovered);
    printf("  Match: %s\n", (recovered == secret) ? "YES ?" : "NO ?");

    /* ?? Step 5: Demonstrate perfect secrecy ?? */
    printf("\nStep 5: Security analysis:\n");
    printf("  Perfect secrecy: t-1=%d shares reveal NO information\n", t - 1);
    printf("  Is perfectly secure with %d shares? %s\n", t - 1,
           shamir_is_perfectly_secure(t, t - 1) ? "YES ?" : "NO");
    printf("  Is perfectly secure with %d shares? %s\n", t,
           shamir_is_perfectly_secure(t, t) ? "YES" : "NO ? (need t to reconstruct)");
    printf("  Entropy per share: %.2f bits\n", shamir_entropy_per_share(t, p));
    printf("  Max secret size: %llu distinct values\n",
           (unsigned long long)shamir_max_secret_size(p));

    /* ?? Step 6: Homomorphic property demo ?? */
    printf("\nStep 6: Homomorphic property:\n");
    printf("  Adding shares at same x-coordinate adds the secrets.\n");
    ShamirScheme* s2 = shamir_create(t, n, p);
    shamir_share(s2, 10);
    ShamirShare a, b, sum;
    shamir_get_share(scheme, 1, &a);
    shamir_get_share(s2, 1, &b);
    shamir_add_shares(&a, &b, &sum);
    printf("  Share(42) + Share(10) at x=1: y = %llu + %llu = %llu (mod %llu)\n",
           (unsigned long long)a.y, (unsigned long long)b.y,
           (unsigned long long)sum.y, (unsigned long long)p);

    shamir_free(scheme);
    shamir_free(s2);

    printf("\n? Shamir Secret Sharing demo complete.\n");
    return 0;
}
