/*
 * garbled_circuit.h - Yao's Garbled Circuit Protocol (Main Header)
 *
 * L1 Definitions: GarbledCircuit, Garbler, Evaluator, GCProtocol
 * L2 Core Concepts: Two-party secure computation, garbled circuit evaluation
 * L4 Fundamental Laws: Security against semi-honest adversaries
 * L5 Algorithms: Full garbling + evaluation pipeline
 *
 * Yao's Garbled Circuit Protocol (Yao 1982/1986):
 *   1. Garbler (Alice) constructs boolean circuit C for function f
 *   2. Garbler assigns two random labels per wire: (k_w^0, k_w^1)
 *   3. Garbler encrypts each gate's truth table using wire labels as keys
 *   4. Garbler sends garbled circuit + her input labels to Evaluator
 *   5. Evaluator (Bob) obtains his input labels via OT from Garbler
 *   6. Evaluator evaluates gate-by-gate, decrypting one row per gate
 *   7. Evaluator sends output labels to Garbler for decoding (or learns output directly)
 *
 * Security properties (semi-honest model):
 *   - Privacy: Evaluator learns only f(x,y) and nothing about Garbler's input x
 *   - Privacy: Garbler learns nothing about Evaluator's input y
 *   - Correctness: Evaluator obtains f(x,y) with overwhelming probability
 *
 * References:
 *   Yao (FOCS 1982) - first description, oral presentation
 *   Yao (FOCS 1986) - published version
 *   Lindell-Pinkas (J. Cryptology 2009) - detailed proof
 *   Bellare-Hoang-Rogaway (CCS 2012) - foundations of garbling schemes
 *
 * Courses: Stanford CS355, MIT 6.875, Berkeley CS276, Princeton COS 551
 */

#ifndef GARBLED_CIRCUIT_H
#define GARBLED_CIRCUIT_H

#include "wire_label.h"
#include "boolean_circuit.h"
#include "garbled_gate.h"
#include "oblivious_transfer.h"
#include <stdint.h>

/* =========================================================================
 * L1: Core Protocol Types
 * ========================================================================= */

/* Security parameter (symmetric security level in bits) */
#define GC_SECURITY_PARAM  128

/* Garbled circuit �� the complete garbled representation */
typedef struct {
    BooleanCircuit* circuit;           /* original boolean circuit */
    GarbledTable*   tables;            /* one garbled table per gate */
    int             num_tables;
    WireEncodingPair* wire_encodings;  /* encodings for all wires */
    int               num_wire_encodings;
    FreeXORParams     free_xor;        /* Free-XOR parameters */
    GarbleMode        mode;            /* garbling optimization mode */
    WireEncodingPair  not_dummy_enc;   /* dummy encoding for NOT gates (single input) */
    /* Mapping: circuit wire index -> encoding pair index */
    int*              wire_to_enc;
} GarbledCircuit;

/* Garbler's role state */
typedef struct {
    GarbledCircuit* gc;           /* the garbled circuit being created */
    int*            input_wires;   /* wires corresponding to garbler's inputs */
    int*            input_values;  /* garbler's private input values */
    int             num_inputs;
    int             is_complete;   /* 1 if garbling finished */
} Garbler;

/* Evaluator's role state */
typedef struct {
    GarbledCircuit* gc;           /* the received garbled circuit */
    int*            input_wires;   /* wires corresponding to evaluator's inputs */
    int*            input_values;  /* evaluator's private input values */
    int             num_inputs;
    WireEncoding*   wire_labels;   /* known labels (one per wire evaluated so far) */
    int             num_known;
    int*            output_wires;  /* output wire indices */
    int*            output_values; /* decrypted output values */
    int             num_outputs;
    int             is_complete;   /* 1 if evaluation finished */
} Evaluator;

/* L1: Result of a GC protocol execution */
typedef struct {
    int*  output_values;   /* f(garbler_input, evaluator_input) */
    int   num_outputs;
    int   success;         /* 1 if protocol completed correctly */
    char  error[256];      /* error message if any */
} GCResult;

/* =========================================================================
 * L2: Garbled Circuit Construction (Garbler side)
 * ========================================================================= */

/* Create a garbler for the given circuit and garbling mode.
 * Returns NULL on failure. */
Garbler* gc_garbler_create(BooleanCircuit* circuit, GarbleMode mode);

/* Set the garbler's private inputs.
 * input_wires: wire indices mapped to garbler's inputs.
 * input_values: 0/1 values for each input wire. */
int gc_garbler_set_inputs(Garbler* garbler, const int* input_wires,
                           const int* input_values, int num_inputs);

/* Generate all wire labels. This is step 1 of garbling. */
int gc_generate_wire_labels(Garbler* garbler);

/* Garble all gates. This is step 2 of garbling.
 * For each gate, creates the appropriate garbled table.
 * After this, the garbled circuit is ready to send. */
int gc_garble_all_gates(Garbler* garbler);

/* Get the garbled input labels for the evaluator's wires.
 * These are sent via OT to the evaluator. */
OTMessagePair* gc_get_evaluator_ot_messages(const Garbler* garbler,
                                              const int* eval_input_wires,
                                              int num_eval_inputs,
                                              int* out_count);

/* Get the garbler's encoded input labels (to send directly to evaluator) */
WireEncoding* gc_get_garbler_input_labels(const Garbler* garbler, int* out_count);

/* Free garbler resources */
void gc_garbler_free(Garbler* garbler);

/* =========================================================================
 * L2: Garbled Circuit Evaluation (Evaluator side)
 * ========================================================================= */

/* Create an evaluator for a received garbled circuit. */
Evaluator* gc_evaluator_create(GarbledCircuit* gc);

/* Set evaluator's private input wires and values.
 * The evaluator knows its own logical input values, but must obtain
 * the corresponding wire labels via OT from the garbler. */
int gc_evaluator_set_inputs(Evaluator* evaluator, const int* input_wires,
                             const int* input_values, int num_inputs);

/* Receive garbler's input labels (sent directly by garbler).
 * These labels reveal nothing about garbler's inputs by design. */
int gc_evaluator_receive_garbler_inputs(Evaluator* evaluator,
                                         const WireEncoding* garbler_labels,
                                         int num_labels);

/* Receive own input labels via OT results.
 * These are the labels the evaluator obtained through OT. */
int gc_evaluator_receive_own_inputs(Evaluator* evaluator,
                                     const WireEncoding* ot_results,
                                     int num_results);

/* Evaluate the entire garbled circuit.
 * Processes gates in topological order, decrypting one row per gate.
 * After this, evaluator has output wire labels but not yet decoded values. */
int gc_evaluate(Evaluator* evaluator);

/* Decode output labels to obtain f(x,y) in plain form.
 * If the garbler shares the output encoding table, the evaluator can
 * decode directly. Otherwise, garbler decodes. */
int gc_evaluator_decode_outputs(Evaluator* evaluator,
                                 const WireEncodingPair* output_encodings,
                                 int num_outputs);

/* Free evaluator resources */
void gc_evaluator_free(Evaluator* evaluator);

/* =========================================================================
 * L4: Security Verification
 * ========================================================================= */

/* Verify that a garbled circuit is correctly formed.
 * Checks: all tables present, wire encoding consistency, topological order. */
int gc_verify(const GarbledCircuit* gc);

/* Simulate the evaluator's view to prove security.
 * In the semi-honest model, the evaluator's view must be simulatable
 * given only f(x,y) and the evaluator's input y. */
int gc_simulate_evaluator_view(const BooleanCircuit* circuit,
                                const int* output_values,
                                const int* evaluator_inputs,
                                int num_eval_inputs);

/* Verify correctness: evaluating the garbled circuit on all-zero inputs
 * should match evaluating the original circuit on the same inputs. */
int gc_verify_correctness(const GarbledCircuit* gc);

/* =========================================================================
 * L7: High-Level Protocol Execution
 * ========================================================================= */

/* Run the complete 2-party computation protocol.
 * garbler_input/values: Alice's private inputs
 * eval_input/values: Bob's private inputs
 * mode: garbling mode
 * Returns circuit evaluation result. */
GCResult gc_run_protocol(const BooleanCircuit* circuit,
                          const int* garbler_input_wires,
                          const int* garbler_input_values,
                          int num_garbler_inputs,
                          const int* eval_input_wires,
                          const int* eval_input_values,
                          int num_eval_inputs,
                          GarbleMode mode);

/* Print a human-readable summary of the garbled circuit */
void gc_print_summary(const GarbledCircuit* gc);

/* Get total size of garbled circuit in bytes */
long long gc_total_size(const GarbledCircuit* gc);

/* Get number of non-free gates (gates requiring ciphertexts) */
int gc_num_nonfree_gates(const GarbledCircuit* gc);

#endif /* GARBLED_CIRCUIT_H */
