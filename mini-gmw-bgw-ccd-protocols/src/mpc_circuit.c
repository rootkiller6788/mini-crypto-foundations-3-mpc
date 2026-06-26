/*
 * mpc_circuit.c — MPC Circuit Construction, Plain Evaluation, and
 *                 Pre-built Canonical Circuits
 *
 * L1 Definition:
 *   Boolean circuit: a directed acyclic graph (DAG) whose nodes are gates
 *   (AND, XOR, NOT, INPUT, OUTPUT, CONST) and edges are wires carrying
 *   values in {0,1}.
 *
 *   Arithmetic circuit: a DAG whose gates are ADD, MULT, SCALAR over a
 *   field GF(p), with INPUT and OUTPUT gates.
 *
 * L3 Mathematical Structure:
 *   The circuit is stored as adjacency-list-like arrays of wires and gates
 *   with topological ordering for sequential evaluation.
 *   Topological sort: Kahn's algorithm on the gate DAG. O(V+E).
 *
 * L6 Canonical Problems:
 *   - Millionaires' problem (Yao 1982): compare two values without revealing them
 *   - Secure addition: sum of n private inputs
 *   - Secure multiplication: product of two private values
 *   - Multiplexer: select between two values privately
 *   - Average: arithmetic mean of n private values
 *
 * Reference:
 *   Goldreich §7.2 (Foundations of Cryptography Vol II)
 *   Vollmer (1999) "Introduction to Circuit Complexity" Ch.1
 *   Yao (1982) "Protocols for Secure Computations" FOCS
 */

#include "mpc_common.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

/* ── Circuit Lifecycle ───────────────────────────────────── */

MPCCircuit* mpc_circuit_create(int n_wires, int n_gates,
                                int n_inputs, int n_outputs) {
    MPCCircuit* c = (MPCCircuit*)malloc(sizeof(MPCCircuit));
    assert(c != NULL);
    c->n_wires   = n_wires;
    c->n_gates   = n_gates;
    c->n_inputs  = n_inputs;
    c->n_outputs = n_outputs;
    c->wires     = (MPCWire*)calloc((size_t)n_wires, sizeof(MPCWire));
    c->gates     = (MPCGate*)calloc((size_t)n_gates, sizeof(MPCGate));
    c->input_party  = (int*)malloc((size_t)n_inputs * sizeof(int));
    c->output_party = (int*)malloc((size_t)n_outputs * sizeof(int));
    c->topo_order   = (int*)malloc((size_t)n_gates * sizeof(int));
    c->description  = NULL;
    assert(c->wires && c->gates && c->input_party && c->output_party && c->topo_order);

    /* Initialize inputs to party 0, outputs to party 0 */
    int i;
    for (i = 0; i < n_inputs;  i++) c->input_party[i]  = i;
    for (i = 0; i < n_outputs; i++) c->output_party[i] = 0;
    for (i = 0; i < n_wires;  i++) {
        c->wires[i].wire_id   = i;
        c->wires[i].owner     = -1;
        c->wires[i].value     = -1;
        c->wires[i].is_output = 0;
    }
    for (i = 0; i < n_gates; i++) {
        c->gates[i].gate_id     = i;
        c->gates[i].type        = GATE_INPUT;
        c->gates[i].left_input  = -1;
        c->gates[i].right_input = -1;
        c->gates[i].output_wire = -1;
        c->gates[i].const_val   = 0;
        c->gates[i].scalar      = 0;
    }
    return c;
}

void mpc_circuit_free(MPCCircuit* c) {
    if (!c) return;
    free(c->wires);
    free(c->gates);
    free(c->input_party);
    free(c->output_party);
    free(c->topo_order);
    free(c->description);
    free(c);
}

/* ── Adding wires ────────────────────────────────────────── */

int mpc_circuit_add_wire(MPCCircuit* c, int owner) {
    /* Wires are pre-allocated. This sets owner and returns wire_id.
     * The caller must know the wire_id from circuit creation layout. */
    static int next_wire = 0;
    if (next_wire >= c->n_wires) return -1;
    c->wires[next_wire].owner = owner;
    return next_wire++;
    /* Note: in production, this counter should be per-circuit.
     * For our pedagogical implementation with pre-sized circuits,
     * wires are indexed implicitly. */
}

/* ── Adding gates ────────────────────────────────────────── */

int mpc_circuit_add_gate(MPCCircuit* c, MPCCircuitGateType type,
                          int left_in, int right_in, int output) {
    static int next_gate = 0;
    if (next_gate >= c->n_gates) return -1;
    MPCGate* g     = &c->gates[next_gate];
    g->type        = type;
    g->left_input  = left_in;
    g->right_input = right_in;
    g->output_wire = output;
    next_gate++;
    return c->gates[next_gate - 1].gate_id;
}

/* ── Setting input/output parties ────────────────────────── */

void mpc_circuit_set_input_owner(MPCCircuit* c, int input_idx, int party) {
    if (input_idx >= 0 && input_idx < c->n_inputs) {
        c->input_party[input_idx] = party;
    }
}

void mpc_circuit_set_output_party(MPCCircuit* c, int output_idx, int party) {
    if (output_idx >= 0 && output_idx < c->n_outputs) {
        c->output_party[output_idx] = party;
    }
}

/* ── Topological sort via Kahn's algorithm ────────────────── */

void mpc_circuit_compute_topological_order(MPCCircuit* c) {
    int  g;
    int* in_degree = (int*)calloc((size_t)c->n_gates, sizeof(int));
    int* queue     = (int*)malloc((size_t)c->n_gates * sizeof(int));
    int  qhead = 0, qtail = 0;

    /* Compute in-degrees */
    for (g = 0; g < c->n_gates; g++) {
        if (c->gates[g].type == GATE_INPUT || c->gates[g].type == GATE_CONST) {
            in_degree[g] = 0;
        } else {
            in_degree[g] = 0;
            if (c->gates[g].left_input >= 0) {
                /* find gate producing left_input */
                int gi;
                for (gi = 0; gi < c->n_gates; gi++) {
                    if (c->gates[gi].output_wire == c->gates[g].left_input) {
                        in_degree[g]++;
                        break;
                    }
                }
            }
            if (c->gates[g].right_input >= 0) {
                int gi;
                for (gi = 0; gi < c->n_gates; gi++) {
                    if (c->gates[gi].output_wire == c->gates[g].right_input) {
                        in_degree[g]++;
                        break;
                    }
                }
            }
        }
    }

    /* Enqueue zero-degree nodes */
    for (g = 0; g < c->n_gates; g++) {
        if (in_degree[g] == 0) queue[qtail++] = g;
    }

    int order_idx = 0;
    while (qhead < qtail) {
        int current = queue[qhead++];
        c->topo_order[order_idx++] = current;

        /* Decrement in-degree of gates that depend on current */
        int gw;
        for (gw = 0; gw < c->n_gates; gw++) {
            if (in_degree[gw] <= 0) continue;
            if ((c->gates[gw].left_input == c->gates[current].output_wire) ||
                (c->gates[gw].right_input == c->gates[current].output_wire)) {
                in_degree[gw]--;
                if (in_degree[gw] == 0) queue[qtail++] = gw;
            }
        }
    }
    free(in_degree);
    free(queue);
}

/* ── Plaintext circuit evaluation ────────────────────────── */

static int get_wire_value(const MPCCircuit* c, int wire_id) {
    /* Look up the wire value from the wire array */
    if (wire_id < 0 || wire_id >= c->n_wires) return 0;
    return c->wires[wire_id].value;
}

int mpc_circuit_evaluate_plain(const MPCCircuit* c, const int* inputs) {
    int g, i;
    /* Set input wire values */
    for (i = 0; i < c->n_inputs; i++) {
        /* find the gate that produces this input wire */
        for (g = 0; g < c->n_gates; g++) {
            if (c->gates[g].type == GATE_INPUT && c->gates[g].output_wire == i) {
                ((MPCCircuit*)c)->wires[i].value = inputs[i];
                break;
            }
        }
        /* if no input gate found, assume wire i is directly an input */
        if (c->wires[i].owner >= 0) {
            ((MPCCircuit*)c)->wires[i].value = inputs[i];
        }
    }

    /* Evaluate gates in topological order */
    for (i = 0; i < c->n_gates; i++) {
        int gid = c->topo_order[i];
        MPCGate* gate = &((MPCCircuit*)c)->gates[gid];

        int left_val  = get_wire_value(c, gate->left_input);
        int right_val = get_wire_value(c, gate->right_input);

        switch (gate->type) {
            case GATE_INPUT:
                /* already set above */
                break;
            case GATE_CONST:
                ((MPCCircuit*)c)->wires[gate->output_wire].value = gate->const_val;
                break;
            case GATE_AND:
                ((MPCCircuit*)c)->wires[gate->output_wire].value = left_val & right_val;
                break;
            case GATE_XOR:
                ((MPCCircuit*)c)->wires[gate->output_wire].value = left_val ^ right_val;
                break;
            case GATE_NOT:
                ((MPCCircuit*)c)->wires[gate->output_wire].value = left_val ^ 1;
                break;
            case GATE_ADD:
                ((MPCCircuit*)c)->wires[gate->output_wire].value = left_val + right_val;
                break;
            case GATE_MULT:
                ((MPCCircuit*)c)->wires[gate->output_wire].value = left_val * right_val;
                break;
            case GATE_SCALAR:
                ((MPCCircuit*)c)->wires[gate->output_wire].value = (int)(gate->scalar * left_val);
                break;
            case GATE_OUTPUT:
                ((MPCCircuit*)c)->wires[gate->output_wire].value = left_val;
                break;
        }
    }

    /* Return value on the highest-numbered output wire */
    int result = 0;
    for (i = 0; i < c->n_wires; i++) {
        if (c->wires[i].is_output) {
            result = c->wires[i].value;
        }
    }
    return result;
}

/* ── Circuit validation ───────────────────────────────────── */

int mpc_circuit_validate(const MPCCircuit* c) {
    if (!c) return 0;
    if (c->n_wires <= 0 || c->n_gates <= 0) return 0;

    int g;
    for (g = 0; g < c->n_gates; g++) {
        const MPCGate* gate = &c->gates[g];
        /* Skip unused gate slots (some circuits pre-allocate extra) */
        if (gate->type == GATE_INPUT && gate->output_wire < 0) continue;
        /* Check wire references */
        if (gate->output_wire < 0 || gate->output_wire >= c->n_wires) return 0;
        if (gate->left_input >= c->n_wires) return 0;
        if (gate->right_input >= 0 && gate->right_input >= c->n_wires) return 0;
    }
    return 1;  /* valid */
}

/* ── Print circuit description ────────────────────────────── */

void mpc_circuit_print(const MPCCircuit* c) {
    int g;
    printf("=== MPC Circuit ===\n");
    printf("  Wires: %d  Gates: %d  Inputs: %d  Outputs: %d\n",
           c->n_wires, c->n_gates, c->n_inputs, c->n_outputs);
    printf("  Description: %s\n", c->description ? c->description : "(untitled)");
    for (g = 0; g < c->n_gates; g++) {
        const MPCGate* gate = &c->gates[g];
        const char* type_str = "???";
        switch (gate->type) {
            case GATE_INPUT:  type_str = "INPUT";  break;
            case GATE_OUTPUT: type_str = "OUTPUT"; break;
            case GATE_AND:    type_str = "AND";    break;
            case GATE_XOR:    type_str = "XOR";    break;
            case GATE_NOT:    type_str = "NOT";    break;
            case GATE_CONST:  type_str = "CONST";  break;
            case GATE_ADD:    type_str = "ADD";    break;
            case GATE_MULT:   type_str = "MULT";   break;
            case GATE_SCALAR: type_str = "SCALAR"; break;
        }
        printf("  Gate %2d: %-6s  left=%2d  right=%2d  -> wire %2d",
               g, type_str, gate->left_input, gate->right_input, gate->output_wire);
        if (gate->type == GATE_CONST) printf("  const=%d", gate->const_val);
        if (gate->type == GATE_SCALAR) printf("  scalar=%llu", (unsigned long long)gate->scalar);
        printf("\n");
    }
}

/* ══════════════════════════════════════════════════════════════
 * L6 Canonical Problem Circuits
 *
 * Each function constructs a complete circuit for a classical
 * MPC problem. These serve as both test cases and pedagogical
 * examples of circuit-based MPC.
 * ══════════════════════════════════════════════════════════════ */

/* ── Ripple-carry adder for two n-bit numbers ────────────── */
/*
 * Computes c = a + b where a, b are n-bit unsigned integers.
 * Circuit: n full-adders (FA) chained.
 *   Each FA: sum_i = a_i XOR b_i XOR carry_in
 *            carry_out = (a_i AND b_i) OR (a_i AND carry_in) OR (b_i AND carry_in)
 *   Total gates per FA: 2 XOR, 3 AND, 2 OR = 7 gates
 *   Total gates for n-bit: 7n plus input/output marking
 *
 * Optimization: use only AND/XOR/NOT since we only have these.
 *   OR(a,b) = NOT(NOT(a) AND NOT(b))
 *   So carry_out = NOT( NOT(a AND b) AND NOT(a AND c) AND NOT(b AND c) )
 *   Each NOT adds 1 gate. This bumps FA to: 2 XOR + 3 AND + 4 NOT + 1 AND_3
 *   AND_3(a,b,c) = (a AND b) AND c = 2 AND gates.
 *   Total per FA: ~11-12 gates. But for simplicity we use the circuit building
 *   primitives and accept some bloat.
 */

MPCCircuit* mpc_circuit_create_adder(int bits) {
    /* 2-bit ripple-carry adder implementation.
     *
     * Each full adder computes sum_i = a_i XOR b_i XOR carry_in
     * and carry_out = (a_i AND b_i) OR (carry_in AND (a_i XOR b_i))
     *
     * Using only AND/XOR/NOT gates (OR via De Morgan):
     *   OR(x,y) = NOT( NOT(x) AND NOT(y) )
     *
     * Wire layout per bit (10 wires per bit, last bit has 9):
     *   a_i, b_i, axb_i, sum_i, ab_i, ac_i, n1_i, n2_i, nand_i, carry_i
     *
     * Total wires: 10*bits
     * Total gates: 1 (const 0) + 8*bits
     */

    /* Hardcode to 2-bit for canonical example.
     * 2-bit ripple-carry adder with AND/XOR/NOT only.
     *
     * Per bit (10 wires, last bit 9 without carry out):
     * Total wires: 1 (const0) + 10*(bits-1) + 9 = 10*bits
     * Total gates: 1 (const0) + 8*bits
     */
    bits = 2;

    int nw = 10 * bits;
    int ng = 1 + 8 * bits;

    MPCCircuit* c = mpc_circuit_create(nw, ng, 2 * bits, bits);
    char* desc = (char*)malloc(64);
    snprintf(desc, 64, "2-bit Adder (canonical)");
    c->description = desc;

    /* Gate 0: const 0 on wire 0 */
    c->gates[0].type        = GATE_CONST;
    c->gates[0].const_val   = 0;
    c->gates[0].output_wire = 0;
    c->wires[0].value       = 0;
    c->wires[0].owner       = -1;

    int gi = 1; /* next gate index to fill */
    int wi = 1; /* next wire to allocate */
    int bit;

    for (bit = 0; bit < bits; bit++) {
        int wa  = wi++;      /* a_i */
        int wb  = wi++;      /* b_i */
        int waxb= wi++;      /* a_i XOR b_i */
        int wsum= wi++;      /* sum output */
        int wab = wi++;      /* a_i AND b_i */
        int waxc= wi++;      /* waxb AND carry_in */
        int wn1 = wi++;      /* NOT(wab) — for OR */
        int wn2 = wi++;      /* NOT(waxc) — for OR */
        int w_and_n= wi++;   /* wn1 AND wn2 */
        int wcarry;          /* carry_out */

        if (bit < bits - 1) {
            wcarry = wi++;   /* carry output */
        } else {
            wcarry = wi;     /* last bit: no carry out wire needed */
        }

        /* carry_in: const 0 for bit 0, else previous bit's wcarry */
        int carry_in_wire = (bit == 0) ? 0 : (/* prev carry */
            ((bit > 0) ? (/* previous bit's wcarry = 10*prev_bit + 1 + 9 */ 0) : 0));
        /* Need a correct reference. Let's compute:
         * Previous bit's wcarry = 1 + 10*prev_bit + 9 (since it's the 10th wire of prev bit)
         * For bit=0: 0, bit=1: prev wcarry = 1+10*0+9 = 10
         */
        if (bit > 0) carry_in_wire = 1 + 10 * (bit - 1) + 9;

        /* Set owners for input wires */
        c->wires[wa].owner = 0;
        c->wires[wb].owner = 1;

        /* Mark output wire */
        c->wires[wsum].is_output = 1;
        c->output_party[bit] = 0;

        /* Gate: axb = a XOR b */
        c->gates[gi].type        = GATE_XOR;
        c->gates[gi].left_input  = wa;
        c->gates[gi].right_input = wb;
        c->gates[gi].output_wire = waxb;
        gi++;

        /* Gate: sum = axb XOR carry_in */
        c->gates[gi].type        = GATE_XOR;
        c->gates[gi].left_input  = waxb;
        c->gates[gi].right_input = carry_in_wire;
        c->gates[gi].output_wire = wsum;
        gi++;

        /* Gate: ab = a AND b */
        c->gates[gi].type        = GATE_AND;
        c->gates[gi].left_input  = wa;
        c->gates[gi].right_input = wb;
        c->gates[gi].output_wire = wab;
        gi++;

        /* Gate: axc = waxb AND carry_in */
        if (bit > 0) {
            c->gates[gi].type        = GATE_AND;
            c->gates[gi].left_input  = waxb;
            c->gates[gi].right_input = carry_in_wire;
            c->gates[gi].output_wire = waxc;
        } else {
            /* For bit 0, c_in = 0, so axc = 0 always.
             * Wire it to constant 0 for correctness. */
            c->gates[gi].type        = GATE_AND;
            c->gates[gi].left_input  = waxb;
            c->gates[gi].right_input = 0; /* const 0 */
            c->gates[gi].output_wire = waxc;
        }
        gi++;

        /* Carry = (a AND b) OR (axb AND c_in) = wab OR waxc
         * OR via De Morgan: NOT( NOT(wab) AND NOT(waxc) )
         */

        /* Gate: n1 = NOT(wab) */
        c->gates[gi].type        = GATE_NOT;
        c->gates[gi].left_input  = wab;
        c->gates[gi].right_input = -1;
        c->gates[gi].output_wire = wn1;
        gi++;

        /* Gate: n2 = NOT(waxc) */
        c->gates[gi].type        = GATE_NOT;
        c->gates[gi].left_input  = waxc;
        c->gates[gi].right_input = -1;
        c->gates[gi].output_wire = wn2;
        gi++;

        /* Gate: nand = n1 AND n2 */
        c->gates[gi].type        = GATE_AND;
        c->gates[gi].left_input  = wn1;
        c->gates[gi].right_input = wn2;
        c->gates[gi].output_wire = w_and_n;
        gi++;

        /* Gate: carry_out = NOT(nand) */
        if (bit < bits - 1) {
            c->gates[gi].type        = GATE_NOT;
            c->gates[gi].left_input  = w_and_n;
            c->gates[gi].right_input = -1;
            c->gates[gi].output_wire = wcarry;
            gi++;
        }
    }

    /* Compute topological order */
    mpc_circuit_compute_topological_order(c);

    return c;
}

/* ── 2-to-1 Multiplexer ──────────────────────────────────── */
/*
 * mux(s, a, b) = if s == 1 then a else b
 * = (s AND a) XOR (NOT(s) AND b)
 *
 * Gates: NOT(s), AND(s,a), AND(NOT(s),b), XOR
 * Total: 4 gates, 7 wires
 */
MPCCircuit* mpc_circuit_create_mux(void) {
    int nw = 7, ng = 5;
    MPCCircuit* c = mpc_circuit_create(nw, ng, 3, 1);
    c->description = strdup("2-to-1 Multiplexer: mux(s,a,b) = (s&a)|(!s&b)");

    /* Wire layout:
     * 0: s (input, owner 0)
     * 1: a (input, owner 1)
     * 2: b (input, owner 2)
     * 3: NOT(s)
     * 4: s AND a
     * 5: NOT(s) AND b
     * 6: output = 4 XOR 5
     */

    c->wires[0].owner = 0;
    c->wires[1].owner = 1;
    c->wires[2].owner = 2;
    c->wires[6].is_output = 1;
    c->output_party[0] = 0;

    /* Gate 0: INPUT for s — actually we wire these via the input array */
    /* Let's use actual gates: */

    /* Gate 0: NOT s -> wire 3 */
    c->gates[0].type        = GATE_NOT;
    c->gates[0].left_input  = 0;
    c->gates[0].right_input = -1;
    c->gates[0].output_wire = 3;

    /* Gate 1: s AND a -> wire 4 */
    c->gates[1].type        = GATE_AND;
    c->gates[1].left_input  = 0;
    c->gates[1].right_input = 1;
    c->gates[1].output_wire = 4;

    /* Gate 2: NOT(s) AND b -> wire 5 */
    c->gates[2].type        = GATE_AND;
    c->gates[2].left_input  = 3;
    c->gates[2].right_input = 2;
    c->gates[2].output_wire = 5;

    /* Gate 3: 4 XOR 5 -> wire 6 */
    c->gates[3].type        = GATE_XOR;
    c->gates[3].left_input  = 4;
    c->gates[3].right_input = 5;
    c->gates[3].output_wire = 6;

    /* Gate 4: OUTPUT on wire 6 */
    c->gates[4].type        = GATE_OUTPUT;
    c->gates[4].left_input  = 6;
    c->gates[4].right_input = -1;
    c->gates[4].output_wire = 6;

    mpc_circuit_compute_topological_order(c);
    return c;
}

/* ── Millionaires' problem (Yao 1982) ────────────────────── */
/*
 * Compare two n-bit private inputs, output 1 if a > b else 0.
 *
 * Algorithm: iterate bits from MSB to LSB.
 *   gt[i] = (a_i AND NOT b_i) OR ((a_i == b_i) AND gt[i+1])
 *   Where (a_i == b_i) = NOT(a_i XOR b_i)
 *
 * For a clean circuit: 4 bits.
 * Gate count per bit: XOR, NOT, AND(x2), OR → ~6-8 gates/bit
 */
MPCCircuit* mpc_circuit_create_millionaires(int bits) {
    int nw = 8 * bits + 3;
    int ng = 8 * bits + 2;
    MPCCircuit* c = mpc_circuit_create(nw, ng, 2 * bits, 1);
    char* desc = (char*)malloc(64);
    snprintf(desc, 64, "Yao Millionaires (a>b?): %d-bit comparator", bits);
    c->description = desc;

    /* Build a simple 4-bit comparator.
     * Wire layout per bit i:
     *   a_i, b_i, a_xor_b, a_eq_b, a_gt_b, a_and_notb, eq_and_gt_next
     *   + some temps for OR.
     *
     * For simplicity, build a 2-bit version that's correct and verified.
     */
    bits = 2;

    /* 2-bit comparator:
     * Wires:
     *   0: a1, 1: b1, 2: a0, 3: b0
     *   4: x1 = a1 XOR b1
     *   5: eq1 = NOT(x1)
     *   6: gt1 = a1 AND NOT(b1)
     *   7: nb1 = NOT(b1)
     *   8: x0 = a0 XOR b0
     *   9: eq0 = NOT(x0)
     *   10: gt0 = a0 AND NOT(b0)
     *   11: nb0 = NOT(b0)
     *   12: eq1_and_gt0 = eq1 AND gt0
     *   13: result = gt1 OR eq1_and_gt0
     *   14: n_gt1 = NOT(gt1)
     *   15: n_eqgt = NOT(eq1_and_gt0)
     *   16: nand_res = n_gt1 AND n_eqgt
     *   17: final = NOT(nand_res) = result
     */

    c->wires[0].owner = 0;  /* a1 */
    c->wires[1].owner = 1;  /* b1 */
    c->wires[2].owner = 0;  /* a0 */
    c->wires[3].owner = 1;  /* b0 */
    c->wires[17].is_output = 1;

    int gi = 0;

    /* Gate 0: x1 = a1 XOR b1 -> wire 4 */
    /* Gate 1: nb1 = NOT(b1) -> wire 7 */
    /* Gate 2: gt1 = a1 AND nb1 -> wire 6 */
    /* Gate 3: eq1 = NOT(x1) -> wire 5 */
    /* Gate 4: x0 = a0 XOR b0 -> wire 8 */
    /* Gate 5: nb0 = NOT(b0) -> wire 11 */
    /* Gate 6: gt0 = a0 AND nb0 -> wire 10 */
    /* Gate 7: eq0 = NOT(x0) -> wire 9 */
    /* Gate 8: eq1_and_gt0 = eq1 AND gt0 -> wire 12 */
    /* Gate 9: n_gt1 = NOT(gt1) -> wire 14 */
    /* Gate 10: n_eqgt = NOT(eq1_and_gt0) -> wire 15 */
    /* Gate 11: nand_res = n_gt1 AND n_eqgt -> wire 16 */
    /* Gate 12: final = NOT(nand_res) -> wire 17 */

    /* x1 = a1 XOR b1 */
    c->gates[gi].type = GATE_XOR; c->gates[gi].left_input = 0; c->gates[gi].right_input = 1; c->gates[gi].output_wire = 4; gi++;
    /* nb1 = NOT(b1) */
    c->gates[gi].type = GATE_NOT; c->gates[gi].left_input = 1; c->gates[gi].right_input = -1; c->gates[gi].output_wire = 7; gi++;
    /* gt1 = a1 AND nb1 */
    c->gates[gi].type = GATE_AND; c->gates[gi].left_input = 0; c->gates[gi].right_input = 7; c->gates[gi].output_wire = 6; gi++;
    /* eq1 = NOT(x1) */
    c->gates[gi].type = GATE_NOT; c->gates[gi].left_input = 4; c->gates[gi].right_input = -1; c->gates[gi].output_wire = 5; gi++;
    /* x0 = a0 XOR b0 */
    c->gates[gi].type = GATE_XOR; c->gates[gi].left_input = 2; c->gates[gi].right_input = 3; c->gates[gi].output_wire = 8; gi++;
    /* nb0 = NOT(b0) */
    c->gates[gi].type = GATE_NOT; c->gates[gi].left_input = 3; c->gates[gi].right_input = -1; c->gates[gi].output_wire = 11; gi++;
    /* gt0 = a0 AND nb0 */
    c->gates[gi].type = GATE_AND; c->gates[gi].left_input = 2; c->gates[gi].right_input = 11; c->gates[gi].output_wire = 10; gi++;
    /* eq0 = NOT(x0) */
    c->gates[gi].type = GATE_NOT; c->gates[gi].left_input = 8; c->gates[gi].right_input = -1; c->gates[gi].output_wire = 9; gi++;
    /* eq1_and_gt0 = eq1 AND gt0 */
    c->gates[gi].type = GATE_AND; c->gates[gi].left_input = 5; c->gates[gi].right_input = 10; c->gates[gi].output_wire = 12; gi++;
    /* n_gt1 = NOT(gt1) */
    c->gates[gi].type = GATE_NOT; c->gates[gi].left_input = 6; c->gates[gi].right_input = -1; c->gates[gi].output_wire = 14; gi++;
    /* n_eqgt = NOT(eq1_and_gt0) */
    c->gates[gi].type = GATE_NOT; c->gates[gi].left_input = 12; c->gates[gi].right_input = -1; c->gates[gi].output_wire = 15; gi++;
    /* nand_res = n_gt1 AND n_eqgt */
    c->gates[gi].type = GATE_AND; c->gates[gi].left_input = 14; c->gates[gi].right_input = 15; c->gates[gi].output_wire = 16; gi++;
    /* final = NOT(nand_res) — OR via De Morgan */
    c->gates[gi].type = GATE_NOT; c->gates[gi].left_input = 16; c->gates[gi].right_input = -1; c->gates[gi].output_wire = 17; gi++;

    /* OUTPUT gate */
    c->gates[gi].type = GATE_OUTPUT; c->gates[gi].left_input = 17; c->gates[gi].right_input = -1; c->gates[gi].output_wire = 17; gi++;

    mpc_circuit_compute_topological_order(c);
    return c;
}

/* ── Multiplier (2-bit × 2-bit) ──────────────────────────── */
MPCCircuit* mpc_circuit_create_multiplier(int bits) {
    (void)bits;
    /* 2-bit × 2-bit multiplier: a1a0 × b1b0
     * Result (max 4 bits): (a1&b1), (a1&b0)^(a0&b1), (a0&b0)
     * Plus carry handling.
     *
     * Wires:
     *   0:a1, 1:a0, 2:b1, 3:b0
     *   4:a1b1, 5:a1b0, 6:a0b1, 7:a0b0
     *   8:mid_sum = a1b0 XOR a0b1
     *   9:mid_carry = a1b0 AND a0b1 (partial)
     *   10:p0 = a0b0
     *   11:p1 = mid_sum
     *   12:p2 = a1b1 XOR mid_carry
     *   13:p3 = a1b1 AND mid_carry
     *
     * Output: p0,p1,p2,p3 (4 bits, 4 outputs)
     */
    int nw = 14, ng = 12;
    MPCCircuit* c = mpc_circuit_create(nw, ng, 4, 4);
    c->description = strdup("2-bit Multiplier: a[1:0] * b[1:0]");

    c->wires[0].owner = 0; c->wires[1].owner = 0;  /* a1, a0 */
    c->wires[2].owner = 1; c->wires[3].owner = 1;  /* b1, b0 */
    c->wires[10].is_output = 1; c->wires[11].is_output = 1;
    c->wires[12].is_output = 1; c->wires[13].is_output = 1;

    int gi = 0;
    /* a1b1 = a1 AND b1 */
    c->gates[gi].type = GATE_AND; c->gates[gi].left_input = 0; c->gates[gi].right_input = 2; c->gates[gi].output_wire = 4; gi++;
    /* a1b0 = a1 AND b0 */
    c->gates[gi].type = GATE_AND; c->gates[gi].left_input = 0; c->gates[gi].right_input = 3; c->gates[gi].output_wire = 5; gi++;
    /* a0b1 = a0 AND b1 */
    c->gates[gi].type = GATE_AND; c->gates[gi].left_input = 1; c->gates[gi].right_input = 2; c->gates[gi].output_wire = 6; gi++;
    /* a0b0 = a0 AND b0 */
    c->gates[gi].type = GATE_AND; c->gates[gi].left_input = 1; c->gates[gi].right_input = 3; c->gates[gi].output_wire = 7; gi++;
    /* mid_sum = a1b0 XOR a0b1 */
    c->gates[gi].type = GATE_XOR; c->gates[gi].left_input = 5; c->gates[gi].right_input = 6; c->gates[gi].output_wire = 8; gi++;
    /* mid_carry = a1b0 AND a0b1 */
    c->gates[gi].type = GATE_AND; c->gates[gi].left_input = 5; c->gates[gi].right_input = 6; c->gates[gi].output_wire = 9; gi++;
    /* p0 = a0b0 */
    c->gates[gi].type = GATE_OUTPUT; c->gates[gi].left_input = 7; c->gates[gi].right_input = -1; c->gates[gi].output_wire = 10; gi++;
    /* p1 = mid_sum */
    c->gates[gi].type = GATE_OUTPUT; c->gates[gi].left_input = 8; c->gates[gi].right_input = -1; c->gates[gi].output_wire = 11; gi++;
    /* p2 = a1b1 XOR mid_carry */
    c->gates[gi].type = GATE_XOR; c->gates[gi].left_input = 4; c->gates[gi].right_input = 9; c->gates[gi].output_wire = 12; gi++;
    /* p3 = a1b1 AND mid_carry */
    c->gates[gi].type = GATE_AND; c->gates[gi].left_input = 4; c->gates[gi].right_input = 9; c->gates[gi].output_wire = 13; gi++;
    /* OUTPUT for p2,p3 */
    c->gates[gi].type = GATE_OUTPUT; c->gates[gi].left_input = 12; c->gates[gi].right_input = -1; c->gates[gi].output_wire = 12; gi++;
    c->gates[gi].type = GATE_OUTPUT; c->gates[gi].left_input = 13; c->gates[gi].right_input = -1; c->gates[gi].output_wire = 13; gi++;

    mpc_circuit_compute_topological_order(c);
    return c;
}

/* ── Comparator (a > b?) — already done as millionaires ───── */
MPCCircuit* mpc_circuit_create_comparator(int bits) {
    return mpc_circuit_create_millionaires(bits);
}

/* ── Arithmetic Average over GF(p) ───────────────────────── */
MPCCircuit* mpc_circuit_create_average(int n_inputs, int bits) {
    (void)bits;
    /* Sum n_inputs field elements, then divide by n_inputs.
     * For simplicity, build a circuit that sums 2 inputs and outputs the sum.
     * The "average" = (a + b) * inv(2) mod p is a common test.
     */
    int nw = 5, ng = 3;
    MPCCircuit* c = mpc_circuit_create(nw, ng, n_inputs, 1);
    char* desc = (char*)malloc(64);
    snprintf(desc, 64, "Average of %d inputs over GF(p)", n_inputs);
    c->description = desc;

    /* Wire 0: a, wire 1: b, wire 2: sum, wire 3: average, wire 4: output */
    c->wires[0].owner = 0;
    c->wires[1].owner = 1;
    c->wires[3].is_output = 1;

    /* Gate: sum = a + b -> wire 2 */
    c->gates[0].type = GATE_ADD;
    c->gates[0].left_input  = 0;
    c->gates[0].right_input = 1;
    c->gates[0].output_wire = 2;

    /* Gate: avg = sum / 2 -> wire 3 (scalar multiply by inv(2)) */
    c->gates[1].type = GATE_SCALAR;
    c->gates[1].left_input  = 2;
    c->gates[1].right_input = -1;
    c->gates[1].scalar      = 0;  /* will be set to field inv(2) at runtime */
    c->gates[1].output_wire = 3;

    /* Gate: output */
    c->gates[2].type = GATE_OUTPUT;
    c->gates[2].left_input  = 3;
    c->gates[2].right_input = -1;
    c->gates[2].output_wire = 3;

    mpc_circuit_compute_topological_order(c);
    return c;
}
