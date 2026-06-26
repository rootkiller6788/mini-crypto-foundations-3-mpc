/*
 * circuit_demo.c - Boolean Circuit Construction and Evaluation Demo
 *
 * Demonstrates the boolean circuit building blocks used in garbled
 * circuits: formula parser, adder, comparator, N-way AND.
 *
 * Courses: Stanford CS358, MIT 6.841, CMU 15-855
 */

#include "boolean_circuit.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>

int main(void) {
    printf("=== Boolean Circuit Construction Demo ===\n\n");

    /* 1. Formula parser */
    printf("--- Formula: (a & b) | c ---\n");
    BooleanCircuit f = bc_from_formula("a&b|c");
    bc_print_stats(&f);
    int fin[] = {1, 1, 0};  /* a=1,b=1,c=0 => (1&1)|0 = 1 */
    int fout[1];
    assert(bc_evaluate(&f, fin, fout) == 0);
    printf("  (1&1)|0 = %d\n\n", fout[0]);

    /* 2. Formula: a ^ b */
    printf("--- Formula: a ^ b ---\n");
    BooleanCircuit xor_c = bc_from_formula("a^b");
    bc_print_stats(&xor_c);
    int xin[] = {1, 0};
    int xout[1];
    bc_evaluate(&xor_c, xin, xout);
    printf("  1 XOR 0 = %d\n\n", xout[0]);

    /* 3. 4-bit adder */
    printf("--- 4-bit Adder: 3 + 5 = 8 ---\n");
    BooleanCircuit add = bc_create_adder(4);
    bc_print_stats(&add);
    int add_in[8] = {1,1,0,0, 1,0,1,0};  /* 3=0011, 5=0101 (LSB first) */
    int add_out[5];
    bc_evaluate(&add, add_in, add_out);
    printf("  Sum bits (LSB first): ");
    for (int i = 0; i < 5; i++) printf("%d ", add_out[i]);
    printf("\n  Overflow: %d\n\n", add_out[4]);

    /* 4. Comparator: 10 > 5 */
    printf("--- 4-bit Comparator: 10 > 5? ---\n");
    BooleanCircuit cmp = bc_create_comparator(4);
    bc_print_stats(&cmp);
    int cmp_in[8] = {1,0,1,0, 0,1,0,1};  /* a=1010=10, b=0101=5 */
    int cmp_out[1];
    bc_evaluate(&cmp, cmp_in, cmp_out);
    printf("  Result: %s\n\n", cmp_out[0] ? "YES" : "NO");

    /* 5. N-way AND */
    printf("--- 5-way AND ---\n");
    BooleanCircuit and5 = bc_create_nway_and(5);
    bc_print_stats(&and5);
    int and5in[] = {1, 1, 1, 1, 0};
    int and5out[1];
    bc_evaluate(&and5, and5in, and5out);
    printf("  AND(1,1,1,1,0) = %d\n\n", and5out[0]);

    /* 6. Circuit optimization test */
    printf("--- Optimization: a & 1 = a ---\n");
    BooleanCircuit opt = bc_from_formula("a&1");
    printf("Before optimization:\n");
    bc_print_stats(&opt);
    bc_optimize(&opt);
    printf("After constant folding:\n");
    bc_print_stats(&opt);

    return 0;
}