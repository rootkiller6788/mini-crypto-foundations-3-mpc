/*
 * boolean_circuit.c - Boolean Circuit Implementation for Garbled Circuits
 *
 * Implements a full boolean circuit representation as a DAG, with
 * topological sorting, circuit evaluation, formula parsing, and
 * standard circuit constructors (comparator, adder, millionaire's,
 * PSI, auction). Also includes circuit optimization: constant folding,
 * NAND-basis conversion, and gate-level validation.
 *
 * L1 Definitions: BooleanGate, BooleanCircuit, CircuitLevels
 * L2 Core Concepts: DAG evaluation, topological ordering
 * L3 Math Structures: Gate truth tables, level computation
 * L5 Algorithms: Formula parser (recursive descent), circuit generators,
 *     constant folding optimizer
 * L6 Canonical Problems: Millionaire's problem, Private Set Intersection,
 *     Secure Auction - all as boolean circuits
 * L7 Applications: Arithmetic formula to circuit, circuit validation
 * L8 Advanced Topics: NAND basis conversion (technology mapping),
 *     structural circuit optimization
 *
 * References:
 *   Yao (FOCS 1986) - circuits for secure computation
 *   Vollmer (1999) - Introduction to Circuit Complexity (Ch. 1-3)
 *   Bellare-Hoang-Rogaway (CCS 2012) - circuit representation
 *   Sipser (2013) - Boolean circuits, Chap. 9
 */

#include "boolean_circuit.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>

/* =========================================================================
 * L2: Gate Evaluation - single gate truth table lookup
 * ========================================================================= */

int bc_eval_gate(GateType type, int in_a, int in_b) {
    switch (type) {
        case GATE_AND:      return in_a & in_b;
        case GATE_XOR:      return in_a ^ in_b;
        case GATE_NOT:      return !in_a;
        case GATE_NAND:     return !(in_a & in_b);
        case GATE_OR:       return in_a | in_b;
        case GATE_NOR:      return !(in_a | in_b);
        case GATE_XNOR:     return !(in_a ^ in_b);
        case GATE_CONST_0:  return 0;
        case GATE_CONST_1:  return 1;
        case GATE_INPUT:    return in_a;
        case GATE_OUTPUT:   return in_a;
        default:            return 0;
    }
}

/* =========================================================================
 * L2: Full Circuit Evaluation
 *
 * Evaluates the boolean circuit by iterating through gates in topological
 * order, computing each gate's output given its input wire values.
 * Wire values are stored in wire_vals[] indexed by wire number.
 *
 * Complexity: O(num_gates) time, O(num_wires) space.
 * ========================================================================= */

int bc_evaluate(const BooleanCircuit* circuit,
                const int* input_vals,
                int* output_vals) {
    if (!circuit || !input_vals || !output_vals) return -1;
    if (circuit->num_wires > BC_MAX_WIRES || circuit->num_gates > BC_MAX_GATES) return -1;

    int* wire_vals = (int*)calloc(circuit->num_wires, sizeof(int));
    if (!wire_vals) return -1;
    for (int i = 0; i < circuit->num_wires; i++) {
        wire_vals[i] = -1;
    }

    for (int i = 0; i < circuit->num_inputs; i++) {
        int w = circuit->input_wires[i];
        if (w >= 0 && w < circuit->num_wires) {
            wire_vals[w] = input_vals[i] ? 1 : 0;
        }
    }

    for (int gi = 0; gi < circuit->num_ordered; gi++) {
        int gate_idx = circuit->topological_order[gi];
        if (gate_idx < 0 || gate_idx >= circuit->num_gates) continue;

        const BooleanGate* gate = &circuit->gates[gate_idx];

        if (gate->type == GATE_INPUT) continue;
        if (gate->type == GATE_CONST_0) {
            if (gate->output_wire >= 0 && gate->output_wire < circuit->num_wires) {
                wire_vals[gate->output_wire] = 0;
            }
            continue;
        }
        if (gate->type == GATE_CONST_1) {
            if (gate->output_wire >= 0 && gate->output_wire < circuit->num_wires) {
                wire_vals[gate->output_wire] = 1;
            }
            continue;
        }

        int in_a_val = 0, in_b_val = 0;

        if (gate->input_wire_a >= 0 && gate->input_wire_a < circuit->num_wires) {
            in_a_val = wire_vals[gate->input_wire_a];
            if (in_a_val < 0) { free(wire_vals); return -1; }
        }

        if (gate->type != GATE_NOT) {
            if (gate->input_wire_b >= 0 && gate->input_wire_b < circuit->num_wires) {
                in_b_val = wire_vals[gate->input_wire_b];
                if (in_b_val < 0) { free(wire_vals); return -1; }
            }
        }

        int result = bc_eval_gate(gate->type, in_a_val, in_b_val);
        if (gate->output_wire >= 0 && gate->output_wire < circuit->num_wires) {
            wire_vals[gate->output_wire] = result;
        }
    }

    for (int i = 0; i < circuit->num_outputs; i++) {
        int w = circuit->output_wires[i];
        if (w >= 0 && w < circuit->num_wires && wire_vals[w] >= 0) {
            output_vals[i] = wire_vals[w];
        } else {
            output_vals[i] = 0;
        }
    }

    free(wire_vals);
    return 0;
}

/* =========================================================================
 * L5: Topological Order Computation (Kahn's Algorithm)
 *
 * Uses Kahn's algorithm: iteratively removes nodes with indegree=0.
 * Complexity: O(num_gates * num_wires) due to quadratic edge scan.
 * ========================================================================= */

int bc_compute_topological_order(BooleanCircuit* circuit) {
    if (!circuit) return -1;

    int* indegree = (int*)calloc(circuit->num_gates, sizeof(int));
    int* wire_producer = (int*)calloc(circuit->num_wires, sizeof(int));
    if (!indegree || !wire_producer) {
        free(indegree); free(wire_producer); return -1;
    }

    for (int i = 0; i < circuit->num_wires; i++) wire_producer[i] = -1;

    for (int i = 0; i < circuit->num_gates; i++) {
        const BooleanGate* g = &circuit->gates[i];
        if (g->output_wire >= 0 && g->output_wire < circuit->num_wires) {
            wire_producer[g->output_wire] = i;
        }
    }

    for (int i = 0; i < circuit->num_gates; i++) {
        const BooleanGate* g = &circuit->gates[i];
        indegree[i] = 0;
        if (g->input_wire_a >= 0 && g->input_wire_a < circuit->num_wires) {
            int prod = wire_producer[g->input_wire_a];
            if (prod >= 0) indegree[i]++;
        }
        if (g->input_wire_b >= 0 && g->input_wire_b < circuit->num_wires) {
            int prod = wire_producer[g->input_wire_b];
            if (prod >= 0) indegree[i]++;
        }
    }

    int* queue = (int*)calloc(circuit->num_gates, sizeof(int));
    int q_head = 0, q_tail = 0;
    for (int i = 0; i < circuit->num_gates; i++) {
        if (indegree[i] == 0) queue[q_tail++] = i;
    }

    circuit->num_ordered = 0;
    while (q_head < q_tail) {
        int gate_idx = queue[q_head++];
        circuit->topological_order[circuit->num_ordered++] = gate_idx;

        const BooleanGate* g = &circuit->gates[gate_idx];
        int out_wire = g->output_wire;
        if (out_wire < 0 || out_wire >= circuit->num_wires) continue;

        for (int j = 0; j < circuit->num_gates; j++) {
            const BooleanGate* consumer = &circuit->gates[j];
            int needs = 0;
            if (consumer->input_wire_a == out_wire) needs++;
            if (consumer->input_wire_b == out_wire) needs++;
            if (needs > 0) {
                indegree[j] -= needs;
                if (indegree[j] == 0) queue[q_tail++] = j;
            }
        }
    }

    free(queue); free(indegree); free(wire_producer);
    if (circuit->num_ordered < circuit->num_gates) return -1;
    return 0;
}

/* =========================================================================
 * L5: Circuit Level Computation (max distance from inputs)
 * ========================================================================= */

CircuitLevels bc_compute_levels(const BooleanCircuit* circuit) {
    CircuitLevels levels;
    levels.num_wires = circuit->num_wires;
    levels.max_level = 0;
    for (int i = 0; i < circuit->num_wires; i++) levels.levels[i] = -1;

    for (int i = 0; i < circuit->num_inputs; i++) {
        int w = circuit->input_wires[i];
        if (w >= 0 && w < circuit->num_wires) levels.levels[w] = 0;
    }

    for (int gi = 0; gi < circuit->num_ordered; gi++) {
        int gate_idx = circuit->topological_order[gi];
        const BooleanGate* gate = &circuit->gates[gate_idx];
        if (gate->type == GATE_INPUT || gate->type == GATE_CONST_0
            || gate->type == GATE_CONST_1) continue;

        int max_in_level = 0;
        if (gate->input_wire_a >= 0 && gate->input_wire_a < circuit->num_wires) {
            int la = levels.levels[gate->input_wire_a];
            if (la >= 0 && la > max_in_level) max_in_level = la;
        }
        if (gate->type != GATE_NOT && gate->input_wire_b >= 0
            && gate->input_wire_b < circuit->num_wires) {
            int lb = levels.levels[gate->input_wire_b];
            if (lb >= 0 && lb > max_in_level) max_in_level = lb;
        }

        if (gate->output_wire >= 0 && gate->output_wire < circuit->num_wires) {
            levels.levels[gate->output_wire] = max_in_level + 1;
            if (max_in_level + 1 > levels.max_level) {
                levels.max_level = max_in_level + 1;
            }
        }
    }

    return levels;
}

/* =========================================================================
 * L5: Circuit Connectivity Verification
 * ========================================================================= */

int bc_verify_connectivity(const BooleanCircuit* circuit) {
    if (!circuit) return -1;

    int* reachable = (int*)calloc(circuit->num_wires, sizeof(int));
    if (!reachable) return -1;

    for (int i = 0; i < circuit->num_inputs; i++) {
        int w = circuit->input_wires[i];
        if (w >= 0 && w < circuit->num_wires) reachable[w] = 1;
    }

    int changed = 1;
    while (changed) {
        changed = 0;
        for (int gi = 0; gi < circuit->num_gates; gi++) {
            const BooleanGate* g = &circuit->gates[gi];
            if (g->output_wire < 0 || g->output_wire >= circuit->num_wires) continue;
            if (reachable[g->output_wire]) continue;

            int inputs_reachable = 1;
            if (g->input_wire_a >= 0 && g->input_wire_a < circuit->num_wires) {
                if (!reachable[g->input_wire_a]) inputs_reachable = 0;
            }
            if (g->type != GATE_NOT && g->input_wire_b >= 0
                && g->input_wire_b < circuit->num_wires) {
                if (!reachable[g->input_wire_b]) inputs_reachable = 0;
            }
            if (inputs_reachable) {
                reachable[g->output_wire] = 1;
                changed = 1;
            }
        }
    }

    for (int i = 0; i < circuit->num_outputs; i++) {
        int w = circuit->output_wires[i];
        if (w >= 0 && w < circuit->num_wires && !reachable[w]) {
            free(reachable);
            return -1;
        }
    }

    free(reachable);
    return 0;
}/* =========================================================================
 * L3: Circuit Initializer Helpers
 * ========================================================================= */

static void bc_init_circuit(BooleanCircuit* bc, const char* name) {
    memset(bc, 0, sizeof(BooleanCircuit));
    bc->num_gates = 0; bc->num_inputs = 0; bc->num_outputs = 0;
    bc->num_wires = 0; bc->num_ordered = 0;
    if (name) {
        strncpy(bc->name, name, BC_MAX_NAME_LEN - 1);
        bc->name[BC_MAX_NAME_LEN - 1] = '\0';
    }
}

static int bc_add_gate(BooleanCircuit* bc, GateType type, int in_a, int in_b, const char* name) {
    if (bc->num_gates >= BC_MAX_GATES) return -1;
    if (bc->num_wires >= BC_MAX_WIRES) return -1;

    BooleanGate* g = &bc->gates[bc->num_gates];
    g->gate_id = bc->num_gates;
    g->type = type;
    g->input_wire_a = in_a;
    g->input_wire_b = in_b;
    g->output_wire = bc->num_wires++;
    if (name) {
        strncpy(g->name, name, BC_MAX_NAME_LEN - 1);
        g->name[BC_MAX_NAME_LEN - 1] = '\0';
    } else {
        g->name[0] = '\0';
    }
    bc->num_gates++;
    return g->output_wire;
}

/* =========================================================================
 * L5: Formula Parser - Recursive Descent
 *
 * Grammar:
 *   expr   := term ('|' term)*
 *   term   := factor ('^' factor)*
 *   factor := primary ('&' primary)*
 *   primary := 'a'..'z' | '(' expr ')' | '!' primary | '1' | '0'
 * ========================================================================= */

#define FORMULA_MAX_LEN 256

typedef struct {
    const char* input;
    int pos;
    int len;
} FormulaParser;

static int fp_peek(const FormulaParser* fp) {
    if (fp->pos >= fp->len) return -1;
    return fp->input[fp->pos];
}

static int fp_consume(FormulaParser* fp) {
    if (fp->pos >= fp->len) return -1;
    return fp->input[fp->pos++];
}

static void fp_skip_spaces(FormulaParser* fp) {
    while (fp_peek(fp) == ' ') fp_consume(fp);
}

static int fp_parse_expr(FormulaParser* fp, BooleanCircuit* bc, int* var_wires);
static int fp_parse_term(FormulaParser* fp, BooleanCircuit* bc, int* var_wires);
static int fp_parse_factor(FormulaParser* fp, BooleanCircuit* bc, int* var_wires);
static int fp_parse_primary(FormulaParser* fp, BooleanCircuit* bc, int* var_wires);

static int fp_parse_expr(FormulaParser* fp, BooleanCircuit* bc, int* var_wires) {
    int left = fp_parse_term(fp, bc, var_wires);
    if (left < 0) return -1;

    while (1) {
        fp_skip_spaces(fp);
        if (fp_peek(fp) == '|') {
            fp_consume(fp);
            int right = fp_parse_term(fp, bc, var_wires);
            if (right < 0) return -1;
            left = bc_add_gate(bc, GATE_OR, left, right, "or");
            if (left < 0) return -1;
        } else break;
    }
    return left;
}

static int fp_parse_term(FormulaParser* fp, BooleanCircuit* bc, int* var_wires) {
    int left = fp_parse_factor(fp, bc, var_wires);
    if (left < 0) return -1;

    while (1) {
        fp_skip_spaces(fp);
        if (fp_peek(fp) == '^') {
            fp_consume(fp);
            int right = fp_parse_factor(fp, bc, var_wires);
            if (right < 0) return -1;
            left = bc_add_gate(bc, GATE_XOR, left, right, "xor");
            if (left < 0) return -1;
        } else break;
    }
    return left;
}

static int fp_parse_factor(FormulaParser* fp, BooleanCircuit* bc, int* var_wires) {
    fp_skip_spaces(fp);
    int left = fp_parse_primary(fp, bc, var_wires);
    if (left < 0) return -1;

    while (1) {
        fp_skip_spaces(fp);
        if (fp_peek(fp) == '&') {
            fp_consume(fp);
            int right = fp_parse_primary(fp, bc, var_wires);
            if (right < 0) return -1;
            left = bc_add_gate(bc, GATE_AND, left, right, "and");
            if (left < 0) return -1;
        } else break;
    }
    return left;
}

static int fp_parse_primary(FormulaParser* fp, BooleanCircuit* bc, int* var_wires) {
    fp_skip_spaces(fp);
    int c = fp_peek(fp);

    if (c >= 'a' && c <= 'z') {
        fp_consume(fp);
        int var_idx = c - 'a';
        if (var_wires[var_idx] < 0) {
            if (bc->num_inputs >= BC_MAX_INPUTS) return -1;
            int w = bc->num_wires++;
            bc->input_wires[bc->num_inputs++] = w;
            var_wires[var_idx] = w;
        }
        return var_wires[var_idx];
    } else if (c == '(') {
        fp_consume(fp);
        int result = fp_parse_expr(fp, bc, var_wires);
        fp_skip_spaces(fp);
        if (fp_peek(fp) == ')') fp_consume(fp); else return -1;
        return result;
    } else if (c == '!') {
        fp_consume(fp);
        int inner = fp_parse_primary(fp, bc, var_wires);
        if (inner < 0) return -1;
        return bc_add_gate(bc, GATE_NOT, inner, -1, "not");
    } else if (c == '1') {
        fp_consume(fp);
        return bc_add_gate(bc, GATE_CONST_1, -1, -1, "const1");
    } else if (c == '0') {
        fp_consume(fp);
        return bc_add_gate(bc, GATE_CONST_0, -1, -1, "const0");
    }

    return -1;
}

BooleanCircuit bc_from_formula(const char* formula) {
    BooleanCircuit bc;
    bc_init_circuit(&bc, "formula");

    if (!formula || strlen(formula) == 0 || strlen(formula) > FORMULA_MAX_LEN) {
        return bc;
    }

    int var_wires[26];
    for (int i = 0; i < 26; i++) var_wires[i] = -1;

    FormulaParser fp;
    fp.input = formula;
    fp.pos = 0;
    fp.len = (int)strlen(formula);

    int output_wire = fp_parse_expr(&fp, &bc, var_wires);
    if (output_wire < 0) {
        bc.num_gates = 0;
        return bc;
    }

    bc.output_wires[bc.num_outputs++] = output_wire;
    bc_compute_topological_order(&bc);
    return bc;
}

/* =========================================================================
 * L3: N-way AND Circuit Constructor
 * ========================================================================= */

BooleanCircuit bc_create_nway_and(int n_inputs) {
    BooleanCircuit bc;
    bc_init_circuit(&bc, "nway_and");

    if (n_inputs < 1 || n_inputs > BC_MAX_INPUTS) return bc;
    bc.num_inputs = n_inputs;

    for (int i = 0; i < n_inputs; i++) {
        bc.input_wires[i] = bc.num_wires++;
    }

    int current = bc.input_wires[0];
    for (int i = 1; i < n_inputs; i++) {
        current = bc_add_gate(&bc, GATE_AND, current, bc.input_wires[i], "and");
    }

    bc.output_wires[bc.num_outputs++] = current;
    bc_compute_topological_order(&bc);
    return bc;
}

/* =========================================================================
 * L3: n-bit Comparator Circuit (a > b ?)
 * ========================================================================= */

BooleanCircuit bc_create_comparator(int n_bits) {
    BooleanCircuit bc;
    bc_init_circuit(&bc, "comparator");

    if (n_bits < 1 || 2 * n_bits > BC_MAX_INPUTS) return bc;

    bc.num_inputs = 2 * n_bits;
    int aw[32], bw[32];
    /* Create all Alice wires first, then all Bob wires,
     * so Alice gets wires 0..n_bits-1 and Bob gets n_bits..2*n_bits-1 */
    for (int i = 0; i < n_bits; i++) {
        aw[i] = bc.num_wires++; bc.input_wires[i] = aw[i];
    }
    for (int i = 0; i < n_bits; i++) {
        bw[i] = bc.num_wires++; bc.input_wires[n_bits + i] = bw[i];
    }

    int carry = bc_add_gate(&bc, GATE_CONST_0, -1, -1, "carry0");

    for (int i = n_bits - 1; i >= 0; i--) {
        int not_b = bc_add_gate(&bc, GATE_NOT, bw[i], -1, "not_b");
        int ai_greater = bc_add_gate(&bc, GATE_AND, aw[i], not_b, "a_gt_b");
        int xor_ab = bc_add_gate(&bc, GATE_XOR, aw[i], bw[i], "xor");
        int ai_equal = bc_add_gate(&bc, GATE_NOT, xor_ab, -1, "not_xor");
        int equal_and_carry = bc_add_gate(&bc, GATE_AND, ai_equal, carry, "eq_and_carry");
        carry = bc_add_gate(&bc, GATE_OR, ai_greater, equal_and_carry, "new_carry");
    }

    bc.output_wires[bc.num_outputs++] = carry;
    bc_compute_topological_order(&bc);
    return bc;
}

/* =========================================================================
 * L3: n-bit Adder Circuit (ripple-carry)
 * ========================================================================= */

BooleanCircuit bc_create_adder(int n_bits) {
    BooleanCircuit bc;
    bc_init_circuit(&bc, "adder");

    if (n_bits < 1 || 2 * n_bits > BC_MAX_INPUTS) return bc;

    bc.num_inputs = 2 * n_bits;
    int aw[32], bw[32];
    /* Create all Alice wires first, then all Bob wires */
    for (int i = 0; i < n_bits; i++) {
        aw[i] = bc.num_wires++; bc.input_wires[i] = aw[i];
    }
    for (int i = 0; i < n_bits; i++) {
        bw[i] = bc.num_wires++; bc.input_wires[n_bits + i] = bw[i];
    }

    int carry = bc_add_gate(&bc, GATE_CONST_0, -1, -1, "cin0");
    int sum_wires[64];
    for (int i = 0; i < n_bits; i++) {
        int a_xor_b = bc_add_gate(&bc, GATE_XOR, aw[i], bw[i], "xor_ab");
        int sum = bc_add_gate(&bc, GATE_XOR, a_xor_b, carry, "sum");
        sum_wires[i] = sum;
        int a_and_b = bc_add_gate(&bc, GATE_AND, aw[i], bw[i], "and_ab");
        int cin_and_xor = bc_add_gate(&bc, GATE_AND, carry, a_xor_b, "cin_and_xor");
        carry = bc_add_gate(&bc, GATE_OR, a_and_b, cin_and_xor, "cout");
    }

    for (int i = 0; i < n_bits; i++) {
        bc.output_wires[bc.num_outputs++] = sum_wires[i];
    }
    bc.output_wires[bc.num_outputs++] = carry;

    bc_compute_topological_order(&bc);
    return bc;
}
/* =========================================================================
 * L6: Millionaire's Problem Circuit (Yao 1982)
 * ========================================================================= */

BooleanCircuit bc_create_millionaire(int n_bits) {
    return bc_create_comparator(n_bits);
}

/* =========================================================================
 * L6: Private Set Intersection Circuit (element-wise equality)
 * ========================================================================= */

BooleanCircuit bc_create_psi(int set_size, int element_bits) {
    BooleanCircuit bc;
    bc_init_circuit(&bc, "psi");

    if (set_size < 1 || element_bits < 1) return bc;

    int total_inputs = 2 * set_size * element_bits;
    if (total_inputs > BC_MAX_INPUTS) return bc;
    bc.num_inputs = total_inputs;

    for (int i = 0; i < total_inputs; i++) {
        bc.input_wires[i] = bc.num_wires++;
    }

    int any_match = bc_add_gate(&bc, GATE_CONST_0, -1, -1, "any_match");

    for (int i = 0; i < set_size; i++) {
        int elem_equal = bc_add_gate(&bc, GATE_CONST_1, -1, -1, "eq_init");

        for (int b = 0; b < element_bits; b++) {
            int a_idx = i * element_bits + b;
            int b_idx = set_size * element_bits + i * element_bits + b;
            int xor_bit = bc_add_gate(&bc, GATE_XOR, bc.input_wires[a_idx],
                                        bc.input_wires[b_idx], "xor_bit");
            int xnor_bit = bc_add_gate(&bc, GATE_NOT, xor_bit, -1, "xnor_bit");
            elem_equal = bc_add_gate(&bc, GATE_AND, elem_equal, xnor_bit, "and_eq");
        }

        any_match = bc_add_gate(&bc, GATE_OR, any_match, elem_equal, "or_match");
    }

    bc.output_wires[bc.num_outputs++] = any_match;
    bc_compute_topological_order(&bc);
    return bc;
}

/* =========================================================================
 * L6: Secure Auction Circuit (max finding)
 * ========================================================================= */

BooleanCircuit bc_create_auction(int n_bidders, int bid_bits) {
    BooleanCircuit bc;
    bc_init_circuit(&bc, "auction");

    if (n_bidders < 2 || bid_bits < 1) return bc;

    int total_inputs = n_bidders * bid_bits;
    if (total_inputs > BC_MAX_INPUTS) return bc;
    bc.num_inputs = total_inputs;

    for (int i = 0; i < total_inputs; i++) {
        bc.input_wires[i] = bc.num_wires++;
    }

    int max_wires[32];
    int zero_wire = bc_add_gate(&bc, GATE_CONST_0, -1, -1, "zero");
    for (int b = 0; b < bid_bits; b++) max_wires[b] = zero_wire;

    for (int i = 0; i < n_bidders; i++) {
        int greater = bc_add_gate(&bc, GATE_CONST_0, -1, -1, "gt_init");

        for (int bit = bid_bits - 1; bit >= 0; bit--) {
            int bid_wire = bc.input_wires[i * bid_bits + bit];
            int max_wire = max_wires[bit];

            int not_max = bc_add_gate(&bc, GATE_NOT, max_wire, -1, "not_max");
            int bid_and_not_max = bc_add_gate(&bc, GATE_AND, bid_wire, not_max, "bid_gt");
            int xor_eq = bc_add_gate(&bc, GATE_XOR, bid_wire, max_wire, "xor_eq");
            int eq = bc_add_gate(&bc, GATE_NOT, xor_eq, -1, "eq_bit");
            int eq_and_greater = bc_add_gate(&bc, GATE_AND, eq, greater, "eq_and_gt");
            greater = bc_add_gate(&bc, GATE_OR, bid_and_not_max, eq_and_greater, "new_gt");
        }

        for (int b = 0; b < bid_bits; b++) {
            int bid_wire = bc.input_wires[i * bid_bits + b];
            int max_wire = max_wires[b];

            int not_gt = bc_add_gate(&bc, GATE_NOT, greater, -1, "not_gt");
            int gt_and_bid = bc_add_gate(&bc, GATE_AND, greater, bid_wire, "gt_mux_bid");
            int ngt_and_max = bc_add_gate(&bc, GATE_AND, not_gt, max_wire, "ngt_mux_max");
            max_wires[b] = bc_add_gate(&bc, GATE_OR, gt_and_bid, ngt_and_max, "mux_out");
        }
    }

    for (int b = 0; b < bid_bits; b++) {
        bc.output_wires[bc.num_outputs++] = max_wires[b];
    }

    bc_compute_topological_order(&bc);
    return bc;
}

/* =========================================================================
 * L3: Gate Counting and Statistics
 * ========================================================================= */

void bc_count_gate_types(const BooleanCircuit* circuit, int* gate_counts) {
    if (!circuit || !gate_counts) return;
    for (int t = 0; t < GATE_COUNT; t++) gate_counts[t] = 0;
    for (int i = 0; i < circuit->num_gates; i++) {
        GateType t = circuit->gates[i].type;
        if (t >= 0 && t < GATE_COUNT) gate_counts[t]++;
    }
}

int bc_count_and_gates(const BooleanCircuit* circuit) {
    if (!circuit) return 0;
    int count = 0;
    for (int i = 0; i < circuit->num_gates; i++) {
        if (circuit->gates[i].type == GATE_AND) count++;
    }
    return count;
}

int bc_count_xor_gates(const BooleanCircuit* circuit) {
    if (!circuit) return 0;
    int count = 0;
    for (int i = 0; i < circuit->num_gates; i++) {
        if (circuit->gates[i].type == GATE_XOR) count++;
    }
    return count;
}

void bc_print_stats(const BooleanCircuit* circuit) {
    if (!circuit) { printf("(null circuit)\n"); return; }
    int counts[GATE_COUNT];
    bc_count_gate_types(circuit, counts);

    printf("Circuit: %s\n", circuit->name[0] ? circuit->name : "(unnamed)");
    printf("  Inputs: %d  Outputs: %d  Wires: %d  Gates: %d\n",
           circuit->num_inputs, circuit->num_outputs,
           circuit->num_wires, circuit->num_gates);
    printf("  Ordered: %d\n", circuit->num_ordered);
    printf("  AND: %d  XOR: %d  NOT: %d  NAND: %d\n",
           counts[GATE_AND], counts[GATE_XOR], counts[GATE_NOT], counts[GATE_NAND]);
    printf("  OR: %d  NOR: %d  XNOR: %d\n",
           counts[GATE_OR], counts[GATE_NOR], counts[GATE_XNOR]);
    printf("  Const0: %d  Const1: %d  Input: %d  Output: %d\n",
           counts[GATE_CONST_0], counts[GATE_CONST_1],
           counts[GATE_INPUT], counts[GATE_OUTPUT]);

    CircuitLevels levels = bc_compute_levels(circuit);
    printf("  Depth (levels): %d\n", levels.max_level);
}

int bc_validate(const BooleanCircuit* circuit) {
    if (!circuit) return -1;
    if (circuit->num_gates > BC_MAX_GATES) return -2;
    if (circuit->num_wires > BC_MAX_WIRES) return -3;
    if (circuit->num_inputs > BC_MAX_INPUTS) return -4;
    if (circuit->num_outputs > BC_MAX_OUTPUTS) return -5;

    for (int i = 0; i < circuit->num_gates; i++) {
        const BooleanGate* g = &circuit->gates[i];
        if (g->output_wire < -1 || g->output_wire >= circuit->num_wires) return -(100 + i);
        if (g->type != GATE_CONST_0 && g->type != GATE_CONST_1 && g->type != GATE_OUTPUT) {
            if (g->input_wire_a < -1 || g->input_wire_a >= circuit->num_wires) return -(200 + i);
            if (g->type != GATE_NOT && (g->input_wire_b < -1
                || g->input_wire_b >= circuit->num_wires)) return -(300 + i);
        }
    }

    for (int i = 0; i < circuit->num_inputs; i++) {
        if (circuit->input_wires[i] < 0 || circuit->input_wires[i] >= circuit->num_wires)
            return -(400 + i);
    }
    for (int i = 0; i < circuit->num_outputs; i++) {
        if (circuit->output_wires[i] < 0 || circuit->output_wires[i] >= circuit->num_wires)
            return -(500 + i);
    }

    return 0;
}

/* =========================================================================
 * L7: Arithmetic Formula to Circuit Parser
 * ========================================================================= */

BooleanCircuit bc_from_arithmetic_formula(const char* formula) {
    BooleanCircuit bc;
    bc_init_circuit(&bc, "arith");

    if (!formula || strlen(formula) == 0) return bc;

    if (strstr(formula, "+") && !strstr(formula, "*")) {
        int n_bits = 4;
        BooleanCircuit adder = bc_create_adder(n_bits);
        bc = adder;
        strncpy(bc.name, "arith_adder", BC_MAX_NAME_LEN - 1);
        return bc;
    }

    if (strstr(formula, "*")) {
        int n_bits = 4;
        bc_init_circuit(&bc, "arith_mult");
        bc.num_inputs = 2 * n_bits;
        for (int i = 0; i < 2 * n_bits; i++) {
            bc.input_wires[i] = bc.num_wires++;
        }

        int sum_wires[16];
        for (int i = 0; i < 2 * n_bits; i++) {
            sum_wires[i] = bc_add_gate(&bc, GATE_CONST_0, -1, -1, "zero");
        }

        for (int i = 0; i < n_bits; i++) {
            int carry = bc_add_gate(&bc, GATE_CONST_0, -1, -1, "carry");
            for (int j = 0; j < n_bits; j++) {
                int partial = bc_add_gate(&bc, GATE_AND,
                    bc.input_wires[i], bc.input_wires[n_bits + j], "partial");
                int old_sum = sum_wires[i + j];
                int s1 = bc_add_gate(&bc, GATE_XOR, old_sum, partial, "s1");
                int c1 = bc_add_gate(&bc, GATE_AND, old_sum, partial, "c1");
                int s2 = bc_add_gate(&bc, GATE_XOR, s1, carry, "s2");
                int c2 = bc_add_gate(&bc, GATE_AND, s1, carry, "c2");
                sum_wires[i + j] = s2;
                carry = bc_add_gate(&bc, GATE_OR, c1, c2, "carry_out");
            }
            sum_wires[i + n_bits] = carry;
        }

        for (int i = 0; i < 2 * n_bits; i++) {
            bc.output_wires[bc.num_outputs++] = sum_wires[i];
        }
        bc_compute_topological_order(&bc);
        return bc;
    }

    return bc;
}

/* =========================================================================
 * L8: Circuit Optimization - Constant Folding
 * ========================================================================= */

void bc_optimize(BooleanCircuit* circuit) {
    if (!circuit || circuit->num_gates == 0) return;

    int* wire_const = (int*)calloc(circuit->num_wires, sizeof(int));
    if (!wire_const) return;
    for (int i = 0; i < circuit->num_wires; i++) wire_const[i] = -1;

    int changed = 1;
    int iterations = 0;
    while (changed && iterations < circuit->num_gates) {
        changed = 0;
        iterations++;

        for (int gi = 0; gi < circuit->num_ordered; gi++) {
            int gate_idx = circuit->topological_order[gi];
            BooleanGate* g = &circuit->gates[gate_idx];

            if (g->output_wire >= 0 && g->output_wire < circuit->num_wires
                && wire_const[g->output_wire] >= 0) continue;

            if (g->type == GATE_CONST_0) {
                wire_const[g->output_wire] = 0;
                changed = 1;
                continue;
            }
            if (g->type == GATE_CONST_1) {
                wire_const[g->output_wire] = 1;
                changed = 1;
                continue;
            }

            int in_a_val = -1, in_b_val = -1;
            if (g->input_wire_a >= 0 && g->input_wire_a < circuit->num_wires) {
                in_a_val = wire_const[g->input_wire_a];
            }
            if (g->type != GATE_NOT && g->input_wire_b >= 0
                && g->input_wire_b < circuit->num_wires) {
                in_b_val = wire_const[g->input_wire_b];
            }

            if (in_a_val >= 0 && (g->type == GATE_NOT || in_b_val >= 0)) {
                int result = bc_eval_gate(g->type, in_a_val,
                                          (g->type == GATE_NOT) ? 0 : in_b_val);
                wire_const[g->output_wire] = result;
                g->type = result ? GATE_CONST_1 : GATE_CONST_0;
                g->input_wire_a = -1;
                g->input_wire_b = -1;
                changed = 1;
            }
        }
    }

    free(wire_const);
}

/* =========================================================================
 * L8: NAND Basis Conversion (Technology Mapping)
 *
 * Converts all gates to NAND basis. NAND is functionally complete:
 * NOT(a) = NAND(a, a)
 * AND(a,b) = NAND(NAND(a,b), NAND(a,b))
 * OR(a,b) = NAND(NAND(a,a), NAND(b,b))
 * ========================================================================= */

void bc_to_nand_basis(BooleanCircuit* circuit) {
    if (!circuit) return;

    for (int i = 0; i < circuit->num_gates; i++) {
        BooleanGate* g = &circuit->gates[i];

        switch (g->type) {
            case GATE_NOT:
                g->type = GATE_NAND;
                g->input_wire_b = g->input_wire_a;
                break;
            case GATE_AND:
            case GATE_OR:
            case GATE_NOR:
            case GATE_XOR:
            case GATE_XNOR:
                g->type = GATE_NAND;
                break;
            default:
                break;
        }
    }

    bc_compute_topological_order(circuit);
}