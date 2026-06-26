/*
 * garbled_circuit.h - Yao's Garbled Circuits for Secure 2PC
 *
 * L1 Definitions:
 *   - Garbled Circuit: encrypted Boolean circuit where each wire has two
 *     random labels (for 0 and 1), and each gate is an encrypted truth table.
 *   - Garbler: party that constructs the garbled circuit.
 *   - Evaluator: party that obliviously evaluates the garbled circuit.
 *
 * L2 Core Concepts:
 *   - Point-and-permute: each label has a "color bit" to avoid decrypting all
 *     4 rows per gate (reduces from 4 to 1 decryption). [Beaver-Micali-Rogaway 1990]
 *   - Free-XOR: XOR gates are "free" (no encryption, no garbled table).
 *     [Kolesnikov-Schneider, ICALP 2008]
 *   - Cut-and-choose: garble multiple copies, check some, evaluate rest.
 *     Foundation of covert security for 2PC.
 *
 * L3 Mathematical Structures:
 *   - Wire label = (AES-128 key, color bit) pair
 *   - Garbled gate = 4-row ciphertext table, indexed by input colors
 *   - Circuit = directed acyclic graph (DAG) of Boolean gates
 *   - Double encryption: Enc_{k1,k2}(m) = AES_k1( AES_k2(m) )
 *
 * L4 Fundamental Theorems:
 *   - Yao's Theorem (FOCS 1986): constant-round 2PC for any poly-time function
 *   - Lindell-Pinkas (JoC 2009): cut-and-choose with C circuits achieves
 *     covert security with epsilon = 1/C
 *
 * Reference:
 *   Yao, "How to Generate and Exchange Secrets", FOCS 1986
 *   Lindell & Pinkas, JoC 22:161-188, 2009
 *   Kolesnikov & Schneider, ICALP 2008
 *
 * Courses: Princeton COS 522, CMU 15-455/855, Stanford CS355, MIT 6.876
 */

#ifndef GARBLED_CIRCUIT_H
#define GARBLED_CIRCUIT_H

#include <stdlib.h>
#include <stdint.h>

#define GC_KEY_BYTES       16
#define GC_AES_BLOCK_SIZE  16

/* Wire label: AES-128 key + color bit for point-and-permute */
typedef struct {
    uint8_t key[GC_KEY_BYTES];
    uint8_t color;
} GC_Label;

/* Garbled gate: 4 ciphertext rows, indexed by (color_a, color_b) */
typedef struct {
    uint8_t ciphertexts[4][GC_KEY_BYTES];
} GC_GarbledGate;

typedef enum {
    GC_GATE_AND = 0,
    GC_GATE_OR  = 1,
    GC_GATE_XOR = 2,
    GC_GATE_NAND= 3,
    GC_GATE_NOR = 4,
    GC_GATE_NOT = 5,
} GC_GateType;

/* One gate in a Boolean circuit DAG */
typedef struct {
    int gate_type;
    int input_a;
    int input_b;    /* -1 for unary gates */
    int output;
} GC_CircuitGate;

/* Plain Boolean circuit (DAG of logic gates) */
typedef struct {
    GC_CircuitGate *gates;
    int             n_gates;
    int             n_wires;
    int             n_inputs;
    int             n_outputs;
    int            *output_wires;
} GC_BooleanCircuit;

/* Garbled circuit (fully encrypted) */
typedef struct {
    GC_GarbledGate *gates;
    int             n_gates;
    GC_Label       *output_labels;   /* 2 per output wire for decoding */
    int            *output_wire_ids;
    int             n_outputs;
    int             n_wires;
    int             circuit_id;
} GC_GarbledCircuit;

/* ---- Construction / Evaluation ---- */

/* Garble a Boolean circuit. seed = 32-byte randomness. */
int gc_garble(const GC_BooleanCircuit *circuit, const uint8_t seed[32],
              GC_GarbledCircuit **gc_out);

/* Evaluate garbled circuit. input_labels from OT. output_bits decoded. */
int gc_evaluate(const GC_GarbledCircuit *gc,
                const GC_Label *input_labels, int n_input_labels,
                uint8_t *output_bits);

/* Evaluate a single gate (for verification/debugging) */
GC_Label* gc_evaluate_gate(const GC_GarbledGate *gate,
                           const GC_Label *input_a,
                           const GC_Label *input_b);

/* ---- Cut-and-Choose ---- */

/* Garble n_copies circuits for cut-and-choose. gcs_out caller-freed. */
int gc_cut_and_choose_garble(const GC_BooleanCircuit *circuit,
                              int n_copies, const uint8_t seed[32],
                              GC_GarbledCircuit ***gcs_out);

/* Verify an opened circuit by re-garbling with claimed randomness.
 * Returns 1=correct, 0=cheating detected. */
int gc_verify_opened(const GC_BooleanCircuit *circuit,
                     const GC_GarbledCircuit *gc,
                     const uint8_t seed[32]);

/* Majority vote across n_eval evaluated circuits */
int gc_majority_vote(const GC_GarbledCircuit **gcs, int n_eval,
                     const GC_Label **all_input_labels,
                     uint8_t *output_bits);

/* Decode output labels to bits */
int gc_decode_output(const GC_GarbledCircuit *gc,
                     const GC_Label *computed_labels,
                     uint8_t *output_bits);

/* ---- Circuit Helpers ---- */
GC_BooleanCircuit* gc_circuit_create(int n_inputs, int n_wires, int max_gates);
void gc_circuit_free(GC_BooleanCircuit *c);
int  gc_circuit_add_gate(GC_BooleanCircuit *c, GC_GateType type,
                          int input_a, int input_b, int output);
void gc_circuit_set_outputs(GC_BooleanCircuit *c,
                            const int *output_wires, int n);
void gc_circuit_print(const GC_BooleanCircuit *c);

/* ---- Label Helpers ---- */
void gc_label_generate(GC_Label *label, const uint8_t *seed, int wire_id,
                       int value);
int  gc_label_equal(const GC_Label *a, const GC_Label *b);
void gc_label_copy(GC_Label *dst, const GC_Label *src);
void gc_label_print(const GC_Label *label);

/* ---- GC Lifecycle ---- */
GC_GarbledCircuit* gc_alloc(int n_gates, int n_wires, int n_outputs);
void gc_free(GC_GarbledCircuit *gc);
void gc_print(const GC_GarbledCircuit *gc);

#endif /* GARBLED_CIRCUIT_H */
