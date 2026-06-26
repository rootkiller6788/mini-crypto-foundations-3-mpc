/*
 * mpc_common.h — MPC Common Types, Adversary Models, and Circuit Representations
 *
 * L1 Definitions:
 *   - MPC: Secure multi-party computation enables n parties P₁,...,Pₙ
 *     (each holding private input xᵢ) to jointly compute f(x₁,...,xₙ)
 *     such that: (1) correctness: output = f(x₁,...,xₙ)
 *               (2) privacy: each party learns nothing beyond output
 *   - Adversary models: semi-honest (follows protocol, tries to learn),
 *     malicious (arbitrary deviation), covert (cheats if likely undetected)
 *   - Threshold adversary: corrupts up to t out of n parties
 *   - Boolean circuit: DAG with AND/OR/NOT gates over {0,1}
 *   - Arithmetic circuit: DAG with ADD/MULT gates over a field F
 *
 * L2 Core Concepts:
 *   - Security model types: information-theoretic vs computational
 *   - Honest majority (t < n/2) vs dishonest majority (t < n-1)
 *   - GMW: XOR sharing + OT for AND → semi-honest, any t < n
 *   - BGW: Shamir sharing + degree reduction → t < n/2 (semi), t < n/3 (mal)
 *   - CCD: commitments + ZK → malicious security
 *
 * L3 Mathematical Structures:
 *   - Finite field GF(p) for prime p
 *   - Boolean algebra over GF(2)
 *   - Polynomial ring F[x] for Shamir sharing
 *   - Group G of order q for Pedersen commitments
 *
 * Reference:
 *   Goldreich §7.1-7.5 (Foundations of Cryptography, Vol II)
 *   Cramer, Damgård, Nielsen (2015) "Secure Multiparty Computation"
 *   Ben-Or, Goldwasser, Wigderson (STOC 1988)
 *   Goldreich, Micali, Wigderson (STOC 1987)
 *   Courses: MIT 6.876, Stanford CS355, Princeton COS 551
 */

#ifndef MPC_COMMON_H
#define MPC_COMMON_H

#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* ─────────────────────────────────────────────────────────────
 * Field Element Type
 *
 * We use uint64_t for field elements in GF(p).
 * Default modulus: 2147483647 = 2^31 - 1 (Mersenne prime).
 * This supports exact arithmetic for pedagogical examples.
 * ───────────────────────────────────────────────────────────── */

typedef uint64_t FieldElem;

#define MPC_DEFAULT_PRIME  2147483647ULL  /* 2^31 - 1, Mersenne prime */
#define MPC_SMALL_PRIME    65521ULL        /* largest 16-bit prime */

/* ─────────────────────────────────────────────────────────────
 * Adversary Model (L1)
 *
 * Semi-honest (passive/honest-but-curious):
 *   Adversary follows the protocol exactly but attempts to learn
 *   additional information from the transcript.
 * Malicious (active/Byzantine):
 *   Adversary may arbitrarily deviate from the protocol.
 * Covert:
 *   Adversary willing to cheat only if detection probability
 *   is below a specified threshold epsilon.
 * ───────────────────────────────────────────────────────────── */

typedef enum {
    MPC_SEMI_HONEST  = 0,
    MPC_MALICIOUS    = 1,
    MPC_COVERT       = 2
} MPCAdversaryModel;

/* ─────────────────────────────────────────────────────────────
 * Party Identity
 * ───────────────────────────────────────────────────────────── */

typedef struct {
    int     id;              /* party index 0..n-1 */
    int     n_parties;       /* total number of parties */
    int     threshold;       /* corruption threshold t */
    void*   private_data;    /* opaque party-specific state */
} MPCParty;

/* ─────────────────────────────────────────────────────────────
 * Security Parameters (L2)
 *
 * Defines the security model:
 *   n_parties: total number of parties
 *   threshold t: maximum number of corrupted parties
 *   adversary: semi-honest, malicious, or covert
 *   computational: 1 = computational security, 0 = information-theoretic
 *   stat_sec: statistical security parameter (e.g., 40 for 2^{-40} error)
 *   comp_sec: computational security parameter (e.g., 128-bit)
 * ───────────────────────────────────────────────────────────── */

typedef struct {
    int                 n_parties;
    int                 threshold;
    MPCAdversaryModel   adversary;
    int                 computational;
    int                 stat_sec;
    int                 comp_sec;
} MPCSecurityParams;

/* ─────────────────────────────────────────────────────────────
 * Boolean/Arithmetic Circuit Gate Types (L1, L3)
 *
 * A gate is a node in a DAG. Boolean gates operate on {0,1}.
 * Arithmetic gates operate on field elements.
 *
 * XOR gates in GMW: free (local computation).
 * AND gates in GMW: require 1-out-of-4 OT.
 * ADD gates in BGW: free (local).
 * MULT gates in BGW: require degree reduction.
 * ───────────────────────────────────────────────────────────── */

typedef enum {
    GATE_INPUT  = 0,   /* circuit input wire */
    GATE_OUTPUT = 1,   /* circuit output wire */
    GATE_AND    = 2,   /* AND: g = a AND b */
    GATE_XOR    = 3,   /* XOR: g = a XOR b */
    GATE_NOT    = 4,   /* NOT: g = NOT a */
    GATE_CONST  = 5,   /* constant value */
    GATE_ADD    = 6,   /* arithmetic: g = a + b mod p */
    GATE_MULT   = 7,   /* arithmetic: g = a * b mod p */
    GATE_SCALAR = 8    /* scalar mult: g = c * a mod p */
} MPCCircuitGateType;

/* ─────────────────────────────────────────────────────────────
 * Circuit Wire
 * ───────────────────────────────────────────────────────────── */

typedef struct {
    int     wire_id;        /* unique wire identifier */
    int     owner;          /* party that provides input (-1 if internal) */
    int     value;          /* wire value (0/1) or -1 if unknown */
    int     is_output;      /* 1 if this is a circuit output wire */
} MPCWire;

/* ─────────────────────────────────────────────────────────────
 * Circuit Gate
 *
 * For unary gates (NOT): right_input = -1.
 * For binary gates (AND, XOR, ADD, MULT): both inputs used.
 * ───────────────────────────────────────────────────────────── */

typedef struct {
    int                 gate_id;
    MPCCircuitGateType  type;
    int                 left_input;    /* wire_id of left input */
    int                 right_input;   /* wire_id of right input (-1 for unary) */
    int                 output_wire;   /* wire_id of output */
    int                 const_val;     /* value if GATE_CONST */
    FieldElem           scalar;        /* scalar value if GATE_SCALAR */
} MPCGate;

/* ─────────────────────────────────────────────────────────────
 * Circuit Representation (L1, L3)
 *
 * The circuit is a DAG stored as arrays of wires and gates,
 * with topological ordering for sequential evaluation.
 *
 * For MPC, each party provides shares of its inputs.
 * The circuit is evaluated gate-by-gate on shared values.
 * ───────────────────────────────────────────────────────────── */

typedef struct {
    int         n_wires;
    int         n_gates;
    int         n_inputs;
    int         n_outputs;
    MPCWire*    wires;          /* array[n_wires] */
    MPCGate*    gates;          /* array[n_gates] */
    int*        input_party;    /* array[n_inputs]: party id for each input */
    int*        output_party;   /* array[n_outputs]: party id receiving output */
    int*        topo_order;     /* topological ordering of gate indices */
    char*       description;
} MPCCircuit;

/* ─────────────────────────────────────────────────────────────
 * Protocol Statistics (for benchmarking)
 * ───────────────────────────────────────────────────────────── */

typedef struct {
    int     n_xor_gates;
    int     n_and_gates;
    int     n_add_gates;
    int     n_mult_gates;
    int     n_ot_calls;
    int     n_commitments;
    int     n_broadcasts;
    int64_t communication_bytes;
    double  elapsed_seconds;
} MPCStats;

/* ─────────────────────────────────────────────────────────────
 * Finite Field Arithmetic API (L3)
 *
 * Operations in GF(p):
 *   add(a,b) = (a + b) mod p        (complexity: O(1))
 *   sub(a,b) = (a - b + p) mod p    (complexity: O(1))
 *   mul(a,b) = (a * b) mod p        (complexity: O(log p))
 *   inv(a)   = a^{p-2} mod p        (Fermat's Little Theorem)
 *   pow(a,e) = a^e mod p            (square-and-multiply)
 *
 * Reference: Lidl & Niederreiter, "Finite Fields", section 1.2
 * ───────────────────────────────────────────────────────────── */

void      mpc_field_set_modulus(FieldElem prime);
FieldElem mpc_field_get_modulus(void);

FieldElem mpc_field_add(FieldElem a, FieldElem b);
FieldElem mpc_field_sub(FieldElem a, FieldElem b);
FieldElem mpc_field_mul(FieldElem a, FieldElem b);
FieldElem mpc_field_neg(FieldElem a);
FieldElem mpc_field_inv(FieldElem a);
FieldElem mpc_field_pow(FieldElem a, uint64_t exp);
FieldElem mpc_field_random(void);
int       mpc_field_eq(FieldElem a, FieldElem b);
int       mpc_field_is_zero(FieldElem a);

/* ─────────────────────────────────────────────────────────────
 * Circuit Construction API
 * ───────────────────────────────────────────────────────────── */

MPCCircuit* mpc_circuit_create(int n_wires, int n_gates,
                                int n_inputs, int n_outputs);
int  mpc_circuit_add_wire(MPCCircuit* c, int owner);
int  mpc_circuit_add_gate(MPCCircuit* c, MPCCircuitGateType type,
                           int left_in, int right_in, int output);
void mpc_circuit_set_input_owner(MPCCircuit* c, int input_idx, int party);
void mpc_circuit_set_output_party(MPCCircuit* c, int output_idx, int party);
void mpc_circuit_compute_topological_order(MPCCircuit* c);
int  mpc_circuit_evaluate_plain(const MPCCircuit* c, const int* inputs);
void mpc_circuit_print(const MPCCircuit* c);
void mpc_circuit_free(MPCCircuit* c);
int  mpc_circuit_validate(const MPCCircuit* c);

/* ─────────────────────────────────────────────────────────────
 * MPC Stats & Security Params Display
 * ───────────────────────────────────────────────────────────── */

void mpc_stats_init(MPCStats* s);
void mpc_stats_print(const MPCStats* s);
void mpc_security_params_init(MPCSecurityParams* p, int n, int t,
                               MPCAdversaryModel adv, int computational);
void mpc_security_params_print(const MPCSecurityParams* p);

/* ─────────────────────────────────────────────────────────────
 * Pre-built Test Circuits (L6)
 *
 * Each circuit models a canonical MPC problem:
 *   adder:      sum of two n-bit numbers
 *   comparator: a > b ? (millionaires' problem)
 *   multiplier: a * b
 *   mux:        2-to-1 multiplexer
 *   average:    arithmetic mean of n_inputs values
 * ───────────────────────────────────────────────────────────── */

MPCCircuit* mpc_circuit_create_adder(int bits);
MPCCircuit* mpc_circuit_create_comparator(int bits);
MPCCircuit* mpc_circuit_create_multiplier(int bits);
MPCCircuit* mpc_circuit_create_mux(void);
MPCCircuit* mpc_circuit_create_millionaires(int bits);
MPCCircuit* mpc_circuit_create_average(int n_inputs, int bits);

#endif /* MPC_COMMON_H */
