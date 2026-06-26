/*
 * garbled_gate.h - Garbled Gate Construction and Encryption
 *
 * L1 Definitions: GarbledGate, GarbledTable, GateEncryption
 * L3 Mathematical Structures: Dual-key encryption, garbled row format
 * L4 Fundamental Laws: Security/correctness of garbled gate encryption
 * L5 Algorithms: Yao's original 4-row, point-and-permute, GRR3, half-gates
 *
 * A garbled gate g with input wires a, b and output wire c is represented
 * by a garbled table of 4 ciphertexts (reducible to 3 or 2 with optimizations):
 *
 *   Row (p_a^x, p_b^y): Enc_{k_a^x}(Enc_{k_b^y}(k_c^{g(x,y)}))
 *
 * where p_a^x is the select bit of k_a^x, and (x,y) enumerates {0,1}^2.
 *
 * The evaluator, holding k_a^{v_a} and k_b^{v_b}, uses select bits p_a^{v_a}
 * and p_b^{v_b} to locate the correct row, then decrypts to obtain k_c^{g(v_a,v_b)}.
 *
 * Optimizations implemented:
 *   POINT-AND-PERMUTE: Select bits determine row ordering (no trial decryption)
 *   FREE-XOR:        XOR gates cost 0 ciphertexts
 *   GRR3:            Reduce AND gates from 4 to 3 ciphertexts
 *   HALF-GATES:      Reduce AND gates from 4 to 2 ciphertexts
 *
 * References:
 *   Yao (1986) - original 4-row garbled table
 *   Beaver-Micali-Rogaway (1990) - point-and-permute
 *   Kolesnikov-Schneider (2008) - Free-XOR
 *   Naor-Pinkas-Sumner (1999) - GRR3
 *   Zahur-Rosulek-Evans (Eurocrypt 2015) - Half-Gates
 *
 * Courses: Stanford CS355, MIT 6.875, Princeton COS 551
 */

#ifndef GARBLED_GATE_H
#define GARBLED_GATE_H

#include "wire_label.h"
#include "boolean_circuit.h"
#include <stdint.h>

/* Maximum ciphertext size per row (label + auth tag) */
#define GARBLED_ROW_BYTES  (WIRE_LABEL_BYTES + 4)

/* Maximum rows in a garbled table */
#define MAX_GARBLED_ROWS   4

/* L1: A single encrypted row in a garbled table */
typedef struct {
    uint8_t ciphertext[GARBLED_ROW_BYTES];
    int     len;                    /* actual ciphertext length */
} GarbledRow;

/* L1: The garbled table for one gate */
typedef struct {
    GarbledRow rows[MAX_GARBLED_ROWS];
    int        num_rows;            /* 4 (classic), 3 (GRR3), 2 (half-gates), 0 (XOR with Free-XOR) */
    int        gate_type;           /* the original gate type */
    int        gate_id;             /* unique gate identifier for key derivation */
    int        input_a_wire;        /* input wire a index */
    int        input_b_wire;        /* input wire b index */
    int        output_wire;         /* output wire index */
} GarbledTable;

/* L5: Garbling mode enumeration */
typedef enum {
    GARBLE_CLASSIC = 0,    /* Yao's original: 4 rows per gate */
    GARBLE_PNP,           /* Point-and-permute: 4 rows, ordered by select bits */
    GARBLE_GRR3,          /* Row reduction: 3 rows per gate */
    GARBLE_HALF_GATES,    /* Half-gates: 2 rows per AND gate */
    GARBLE_FREE_XOR       /* With Free-XOR: XOR gates are 0 rows */
} GarbleMode;

/* L3: Encryption result with authentication tag */
typedef struct {
    uint8_t ct[WIRE_LABEL_BYTES];
    uint8_t tag[4];       /* simple MAC tag for integrity */
} Ciphertext;

/* =========================================================================
 * L5: Gate Garbling Algorithms
 * ========================================================================= */

/* Yao's original garbling: 4 rows, trial decryption.
 * For each (x,y) in {0,1}^2, encrypts k_c^{g(x,y)} under k_a^x, k_b^y.
 * Rows are randomly permuted. */
GarbledTable gg_garble_classic(const WireEncodingPair* enc_a,
                                const WireEncodingPair* enc_b,
                                const WireEncodingPair* enc_c,
                                const BooleanGate* gate,
                                int gate_id);

/* Point-and-permute garbling: rows ordered by select bits.
 * Row at position (p_a^x, p_b^y) contains Enc(k_c^{g(x,y)}).
 * Evaluator decrypts exactly the row at (p_a, p_b) using its known labels. */
GarbledTable gg_garble_point_permute(const WireEncodingPair* enc_a,
                                      const WireEncodingPair* enc_b,
                                      const WireEncodingPair* enc_c,
                                      const BooleanGate* gate,
                                      int gate_id);

/* GRR3 garbling: first row encryption key is derived deterministically.
 * Only 3 rows are sent; the evaluator reconstructs the missing row if needed. */
GarbledTable gg_garble_grr3(const WireEncodingPair* enc_a,
                             const WireEncodingPair* enc_b,
                             const WireEncodingPair* enc_c,
                             const BooleanGate* gate,
                             int gate_id);

/* Free-XOR: XOR gate requires ZERO ciphertexts.
 * k_c^0 = k_a^0 XOR k_b^0, k_c^1 = k_c^0 XOR R */
GarbledTable gg_garble_free_xor(const WireEncodingPair* enc_a,
                                 const WireEncodingPair* enc_b,
                                 const WireEncodingPair* enc_c,
                                 int gate_id);

/* Half-Gates (Zahur-Rosulek-Evans 2015): 2 ciphertexts per AND gate.
 * Decomposes AND(a,b) = (a AND r) XOR (a AND (b XOR r)) where r is known to garbler.
 * Garbler half: AND(a, r) - garbler knows both a and r.
 * Evaluator half: a AND (b XOR r) - uses OT-like trick. */
GarbledTable gg_garble_half_gates(const WireEncodingPair* enc_a,
                                   const WireEncodingPair* enc_b,
                                   const WireEncodingPair* enc_c,
                                   const BooleanGate* gate,
                                   int gate_id,
                                   const FreeXORParams* free_xor);

/* =========================================================================
 * L5: Gate Evaluation Algorithms
 * ========================================================================= */

/* Evaluate a garbled gate given input wire encodings.
 * Returns the output wire label for the correct logical value.
 * Uses select bits to locate the correct row. */
WireLabel gg_evaluate(const GarbledTable* table,
                      const WireEncoding* enc_a,
                      const WireEncoding* enc_b);

/* Evaluate a garbled XOR gate with Free-XOR */
WireLabel gg_evaluate_free_xor(const WireEncoding* enc_a,
                                const WireEncoding* enc_b);

/* =========================================================================
 * L4: Encryption/Decryption Primitives for Garbled Rows
 * ========================================================================= */

/* Encrypt a plaintext label under two keys (double encryption).
 * ct = Enc_{key_a}(Enc_{key_b}(plaintext))
 * Uses XOR-based one-time-pad style encryption with key derivation. */
Ciphertext gg_double_encrypt(const WireLabel* key_a,
                              const WireLabel* key_b,
                              const WireLabel* plaintext,
                              int gate_id);

/* Decrypt a double-encrypted ciphertext.
 * Returns plaintext label. Returns all-zero label on failure. */
WireLabel gg_double_decrypt(const WireLabel* key_a,
                             const WireLabel* key_b,
                             const Ciphertext* ct,
                             int gate_id);

/* Single encryption for half-gates construction */
Ciphertext gg_single_encrypt(const WireLabel* key,
                              const WireLabel* plaintext,
                              int gate_id,
                              int tweak);

/* Single decryption for half-gates construction */
WireLabel gg_single_decrypt(const WireLabel* key,
                             const Ciphertext* ct,
                             int gate_id,
                             int tweak);

/* Verify decryption (check MAC tag). Returns 1 if valid, 0 otherwise. */
int gg_verify_decrypt(const WireLabel* result, const Ciphertext* ct);

/* =========================================================================
 * L8: Advanced Gate Operations
 * ========================================================================= */

/* Convert a classic garbled table to point-and-permute format */
GarbledTable gg_convert_to_pnp(const GarbledTable* classic_table,
                                const WirePermBits* pa, const WirePermBits* pb);

/* Compute the size of a garbled table in bytes */
int gg_table_size(const GarbledTable* table);

/* Print a garbled table (for debugging) */
void gg_print_table(const GarbledTable* table);

#endif /* GARBLED_GATE_H */
