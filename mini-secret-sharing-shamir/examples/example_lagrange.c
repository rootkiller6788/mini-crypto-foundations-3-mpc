/* example_lagrange.c - Lagrange interpolation over GF(p) */
#include "lagrange.h"
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    printf("=== Lagrange Interpolation over GF(257) ===\n");
    GFPrime p = 257;
    GFElem xs[] = {1, 2, 3, 4};
    GFElem ys[] = {3, 6, 11, 18}; /* f(x)=x^2+2x, f(0)=0 */
    printf("Points: ");
    int i;
    for (i = 0; i < 4; i++)
        printf("(%llu,%llu) ", (unsigned long long)xs[i], (unsigned long long)ys[i]);
    printf("\n\n");
    printf("Standard Lagrange:\n");
    GFPoly *f = lagrange_interpolate(xs, ys, 4, p);
    gf_poly_print("f", f);
    printf("f(0) = %llu\n", (unsigned long long)gf_poly_eval(f, 0));
    printf("f(5) = %llu\n", (unsigned long long)gf_poly_eval(f, 5));
    printf("\nBarycentric weights (O(t) per eval):\n");
    GFElem *w = barycentric_weights_precompute(xs, 4, p);
    printf("  f(0)=%llu, f(5)=%llu\n",
           (unsigned long long)barycentric_eval(xs, ys, 4, w, 0, p),
           (unsigned long long)barycentric_eval(xs, ys, 4, w, 5, p));
    free(w);
    printf("\nNewton divided differences:\n");
    GFElem *dd = newton_divided_diffs(xs, ys, 4, p);
    printf("  f(0)=%llu, f(5)=%llu\n",
           (unsigned long long)newton_eval(xs, dd, 4, 0, p),
           (unsigned long long)newton_eval(xs, dd, 4, 5, p));
    free(dd);
    gf_poly_free(f);
    return 0;
}
