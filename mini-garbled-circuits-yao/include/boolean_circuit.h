/*
 * boolean_circuit.h - Boolean Circuit Representation for Garbled Circuits
 *
 * L1 Definitions: BooleanGate, BooleanCircuit, CircuitTopology
 * L3 Mathematical Structures: DAG representation, topological ordering, gate types
 *
 * A boolean circuit is a Directed Acyclic Graph (DAG) where:
 * - Input nodes (wires) have no incoming edges
 * - Internal nodes (gates) perform boolean operations on inputs
 * - Output nodes (wires) provide the result of computation
 *
 * Supported gate types (functionally complete basis):
 *   AND, XOR, NOT, NAND, OR, NOR, XNOR
 *
 * For garbled circuits, circuits are TOPOLOGICALLY SORTED so that
 * each gate's inputs are evaluated before the gate itself.
 *
 * References:
 *   Yao (FOCS 1986) - boolean circuits as computation model
 *   Vollmer (1999) - Introduction to Circuit Complexity
 *   Bellare-Hoang-Rogaway (CCS 2012) - circuit representation for garbling
 *
 * Courses: Stanford CS358, MIT 6.841, CMU 15-855
 */

#ifndef BOOLEAN_CIRCUIT_H
#define BOOLEAN_CIRCUIT_H

#include <stdint.h>

#define BC_MAX_GATES      1024
#define BC_MAX_WIRES      2048
#define BC_MAX_INPUTS     256
#define BC_MAX_OUTPUTS    256
#define BC_MAX_NAME_LEN   64

/* L1: Gate type enumeration */
typedef enum {
    GATE_AND = 0,
    GATE_XOR,
    GATE_NOT,
    GATE_NAND,
    GATE_OR,
    GATE_NOR,
    GATE_XNOR,
    GATE_INPUT,    /* pseudo-gate for input wires */
    GATE_OUTPUT,   /* pseudo-gate for output wires */
    GATE_CONST_0,  /* constant 0 */
    GATE_CONST_1,  /* constant 1 */
    GATE_COUNT
} GateType;

/* L1: A single gate in the boolean circuit */
typedef struct {
    int      gate_id;           /* unique identifier */
    GateType type;              /* gate operation */
    int      input_wire_a;      /* first input wire index */
    int      input_wire_b;      /* second input wire index (-1 for NOT) */
    int      output_wire;       /* output wire index */
    char     name[BC_MAX_NAME_LEN];
} BooleanGate;

/* L1: A complete boolean circuit */
typedef struct {
    BooleanGate gates[BC_MAX_GATES];
    int         num_gates;
    int         num_inputs;       /* number of primary input wires */
    int         num_outputs;      /* number of output wires */
    int         num_wires;        /* total wires (inputs + internal + outputs) */
    int         input_wires[BC_MAX_INPUTS];    /* wire indices for inputs */
    int         output_wires[BC_MAX_OUTPUTS];  /* wire indices for outputs */
    int         topological_order[BC_MAX_GATES]; /* gate eval order */
    int         num_ordered;
    char        name[BC_MAX_NAME_LEN];
} BooleanCircuit;

/* L3: Topological level of each wire (max distance from inputs) */
typedef struct {
    int levels[BC_MAX_WIRES];
    int num_wires;
    int max_level;
} CircuitLevels;

/* L2: Evaluate a gate given its input values */
int bc_eval_gate(GateType type, int in_a, int in_b);

/* L2: Evaluate an entire boolean circuit on given input values.
 * input_vals: array of 0/1 for each input wire
 * output_vals: array to receive output wire values
 * Returns 0 on success, -1 on error. */
int bc_evaluate(const BooleanCircuit* circuit,
                const int* input_vals,
                int* output_vals);

/* L5: Compute topological order for the circuit */
int bc_compute_topological_order(BooleanCircuit* circuit);

/* L5: Compute levels (distance from inputs) for all wires */
CircuitLevels bc_compute_levels(const BooleanCircuit* circuit);

/* L5: Verify that output wires only depend on specified input wires */
int bc_verify_connectivity(const BooleanCircuit* circuit);

/* L3: Create a simple circuit from a boolean formula string */
BooleanCircuit bc_from_formula(const char* formula);

/* L3: Create a comparison circuit (a > b?) for n-bit inputs */
BooleanCircuit bc_create_comparator(int n_bits);

/* L3: Create a circuit that computes a_0 AND a_1 AND ... AND a_{n-1} */
BooleanCircuit bc_create_nway_and(int n_inputs);

/* L3: Create an addition circuit for two n-bit inputs */
BooleanCircuit bc_create_adder(int n_bits);

/* L6: Millionaire's problem circuit: a > b for two n-bit numbers */
BooleanCircuit bc_create_millionaire(int n_bits);

/* L6: Private set intersection circuit (element-wise equality) */
BooleanCircuit bc_create_psi(int set_size, int element_bits);

/* L6: Secure auction circuit (max finding) */
BooleanCircuit bc_create_auction(int n_bidders, int bid_bits);

/* L3: Count gates by type. Returns count via gate_counts array (size GATE_COUNT) */
void bc_count_gate_types(const BooleanCircuit* circuit, int* gate_counts);

/* L3: Count total AND gates (non-free gates in garbled circuit context) */
int bc_count_and_gates(const BooleanCircuit* circuit);

/* L3: Count total XOR gates (free gates in garbled circuit context) */
int bc_count_xor_gates(const BooleanCircuit* circuit);

/* L3: Print circuit statistics */
void bc_print_stats(const BooleanCircuit* circuit);

/* L3: Validate circuit integrity */
int bc_validate(const BooleanCircuit* circuit);

/* L7: Create a circuit from arithmetic formula */
BooleanCircuit bc_from_arithmetic_formula(const char* formula);

/* L8: Optimize circuit using boolean identities (constant folding, etc.) */
void bc_optimize(BooleanCircuit* circuit);

/* L8: Replace AND gates with NAND+NOT for technology mapping */
void bc_to_nand_basis(BooleanCircuit* circuit);

#endif /* BOOLEAN_CIRCUIT_H */
