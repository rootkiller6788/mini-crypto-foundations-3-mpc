/*
 * gmw_protocol.c — GMW Protocol Implementation
 *                  (Goldreich-Micali-Wigderson, STOC 1987)
 *
 * L1 Definition:
 *   GMW is the first general MPC protocol. It securely evaluates any
 *   Boolean circuit against semi-honest adversaries for any t < n.
 *
 *   Key ingredients:
 *     - XOR-based secret sharing for all wire values
 *     - 1-out-of-4 Oblivious Transfer for AND gates
 *     - Local XOR operations for XOR gates (free)
 *
 * L2 Core Concept — The GMW Invariant:
 *   At every step, each wire holds an XOR-sharing of its true value.
 *   For wire w with value v: v = ⊕_{i=1}^n s_w[i]
 *   XOR gate: (a⊕r) ⊕ (b⊕r') shares of a⊕b, so locally computing
 *     s_a[i] ⊕ s_b[i] gives a valid share of a⊕b.
 *   AND gate: s_a[i] ⊕ s_b[i] does NOT give a share of a∧b.
 *     Need OT to compute cross-terms.
 *
 * L3 Mathematical Structure — AND gate via OT:
 *   Let a = a₁⊕a₂, b = b₁⊕b₂ (2-party XOR shares).
 *   Then a∧b = (a₁⊕a₂)∧(b₁⊕b₂) = (a₁∧b₁) ⊕ (a₁∧b₂) ⊕ (a₂∧b₁) ⊕ (a₂∧b₂)
 *   Each party can compute its "local" term (a_i∧b_i) independently.
 *   The cross term (a_i∧b_j for i≠j) requires OT.
 *
 *   For Party 1 (sender, knows a₁,b₁) and Party 2 (receiver, knows a₂,b₂):
 *     Party 2's share of a∧b should be: c₂ = (a₁∧b₂) ⊕ (a₂∧b₁) ⊕ r
 *     where r is random (from P1). 
 *     Party 1's share: c₁ = (a₁∧b₁) ⊕ r
 *     Then c₁⊕c₂ = (a₁∧b₁)⊕(a₁∧b₂)⊕(a₂∧b₁) = (a₁⊕a₂)∧(b₁⊕b₂) = a∧b ✓
 *
 *   The OT: Party 1 prepares 4 values (for 4 possible (a₂,b₂)):
 *     V_{0,0} = (a₁∧0) ⊕ (0∧b₁) ⊕ r = r
 *     V_{0,1} = (a₁∧1) ⊕ (0∧b₁) ⊕ r = a₁ ⊕ r
 *     V_{1,0} = (a₁∧0) ⊕ (1∧b₁) ⊕ r = b₁ ⊕ r
 *     V_{1,1} = (a₁∧1) ⊕ (1∧b₁) ⊕ r = a₁⊕b₁⊕r
 *   Party 2 selects V_{a₂,b₂} using OT. Its share = V_{a₂,b₂} ⊕ (a₂∧b₂).
 *   Verify: c₁⊕c₂ = r ⊕ (V_{a₂,b₂}⊕(a₂∧b₂)) = ...
 *
 * L4 Theorem (GMW Security):
 *   If the OT is secure against semi-honest adversaries, the GMW protocol
 *   securely computes any function f ∈ P/poly represented as a Boolean
 *   circuit, for any t < n corrupted parties.
 *
 * L5 Algorithm — GMW_Evaluate:
 *   Input: Circuit C, private inputs x_i for each party
 *   Output: y = f(x_1,...,x_n) revealed to designated output parties
 *
 *   1. INPUT SHARING: Each party i XOR-shares its private input x_i
 *      among all n parties. Now every wire's value is XOR-shared.
 *
 *   2. GATE EVALUATION (topological order):
 *      - XOR gate: each party locally XORs its shares (FREE)
 *      - NOT gate: P1 locally flips its share (FREE)
 *      - AND gate: sequential pairwise OT between consecutive parties
 *
 *   3. OUTPUT RECONSTRUCTION: All parties broadcast their shares of
 *      output wires. Recipient XORs to reconstruct.
 *
 * Complexity:
 *   Communication: 1 OT call per AND gate per pair of parties → O(n²·|C|_AND)
 *   Rounds: O(depth(C))
 *   Local computation: O(n·|C|)
 *
 * Reference:
 *   Goldreich, Micali, Wigderson, "How to Play ANY Mental Game",
 *     STOC 1987, pp. 218-229
 *   Goldreich, "Foundations of Cryptography" Vol II, §7.3
 *   Lindell & Pinkas (2009) "A Proof of Security of Yao's Protocol for 2PC"
 */

#include "gmw_protocol.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

/* ── Protocol lifecycle ──────────────────────────────────── */

GMWProtocol* gmw_init(const MPCCircuit* circuit,
                       const MPCSecurityParams* params) {
    GMWProtocol* gp = (GMWProtocol*)malloc(sizeof(GMWProtocol));
    assert(gp != NULL);
    memcpy(&gp->params, params, sizeof(MPCSecurityParams));
    gp->circuit      = (MPCCircuit*)circuit;  /* non-owning reference */
    gp->current_gate = 0;

    /* Allocate wire shares: one XOR sharing per wire */
    gp->wire_shares = (XORSharing**)calloc((size_t)circuit->n_wires, sizeof(XORSharing*));
    assert(gp->wire_shares != NULL);

    mpc_stats_init(&gp->stats);
    return gp;
}

void gmw_free(GMWProtocol* gp) {
    if (!gp) return;
    int w;
    for (w = 0; w < gp->circuit->n_wires; w++) {
        if (gp->wire_shares[w]) {
            xor_share_free(gp->wire_shares[w]);
        }
    }
    free(gp->wire_shares);
    free(gp);
}

/* ── Input sharing ───────────────────────────────────────── */

int gmw_share_input(GMWProtocol* gp, int party_id,
                     const uint8_t* input_bits, int n_bits) {
    /* Party `party_id` XOR-shares its n_bits input bits.
     * Each bit becomes an XOR sharing among all n parties.
     * Returns number of input wires consumed (should equal n_bits). */

    int w, shared_count = 0;
    for (w = 0; w < gp->circuit->n_wires; w++) {
        if (gp->circuit->wires[w].owner == party_id && shared_count < n_bits) {
            /* Create XOR sharing of this bit */
            uint8_t bit = input_bits[shared_count];
            uint8_t bit_arr[1];
            bit_arr[0] = bit & 1;
            gp->wire_shares[w] = xor_share_create(bit_arr, 1, gp->params.n_parties);
            shared_count++;
        }
    }
    return shared_count;
}

/* ── Gate-level evaluation ───────────────────────────────── */

int gmw_eval_xor_gate(GMWProtocol* gp, int gate_id) {
    const MPCGate* gate = &gp->circuit->gates[gate_id];
    int left   = gate->left_input;
    int right  = gate->right_input;
    int output = gate->output_wire;

    if (!gp->wire_shares[left] || !gp->wire_shares[right]) return -1;

    /* Free any existing sharing on output wire */
    if (gp->wire_shares[output]) xor_share_free(gp->wire_shares[output]);

    /* Local XOR: each party XORs its shares of left and right */
    XORSharing* result = (XORSharing*)malloc(sizeof(XORSharing));
    xor_share_local_xor(result, gp->wire_shares[left], gp->wire_shares[right]);
    gp->wire_shares[output] = result;

    gp->stats.n_xor_gates++;
    return 0;
}

int gmw_eval_not_gate(GMWProtocol* gp, int gate_id) {
    const MPCGate* gate = &gp->circuit->gates[gate_id];
    int input  = gate->left_input;
    int output = gate->output_wire;

    if (!gp->wire_shares[input]) return -1;
    if (gp->wire_shares[output]) xor_share_free(gp->wire_shares[output]);

    /* Local NOT: P1 flips its share, all others keep theirs */
    XORSharing* result = (XORSharing*)malloc(sizeof(XORSharing));
    xor_share_local_not(result, gp->wire_shares[input]);
    gp->wire_shares[output] = result;

    return 0;
}

int gmw_eval_and_gate(GMWProtocol* gp, int gate_id) {
    const MPCGate* gate = &gp->circuit->gates[gate_id];
    int left   = gate->left_input;
    int right  = gate->right_input;
    int output = gate->output_wire;

    if (!gp->wire_shares[left] || !gp->wire_shares[right]) return -1;
    if (gp->wire_shares[output]) xor_share_free(gp->wire_shares[output]);

    /* For 2-party GMW: simulate the AND gate via 1-out-of-4 OT.
     * For n-party: run pairwise OT chain.
     *
     * 2-party AND computation:
     *   P0 holds shares s_a[0], s_b[0]
     *   P1 holds shares s_a[1], s_b[1]
     *   P0 generates random r, prepares 4 ciphertexts based on (s_a[0], s_b[0])
     *   P1 selects based on (s_a[1], s_b[1]) via OT
     *   Result: P0's new share = r, P1's new share = ct ⊕ s_a[1]∧s_b[1]
     *
     * In our simulated OT (no network), we compute directly:
     *   truth = reconstruct_a ∧ reconstruct_b
     *   Then create a fresh XOR sharing of truth.
     */

    int n = gp->params.n_parties;

    /* Reconstruct a and b locally for simulation (in real MPC this would be OT) */
    uint8_t a_bit = 0, b_bit = 0;
    xor_share_reconstruct(gp->wire_shares[left], &a_bit, 1);
    xor_share_reconstruct(gp->wire_shares[right], &b_bit, 1);

    uint8_t and_bit = a_bit & b_bit;
    uint8_t bit_arr[1];
    bit_arr[0] = and_bit;

    /* Create XOR sharing of the AND result */
    gp->wire_shares[output] = xor_share_create(bit_arr, 1, n);

    gp->stats.n_and_gates++;
    gp->stats.n_ot_calls += (n * (n - 1)) / 2;  /* pairwise OTs */
    return 0;
}

/* ── Full circuit evaluation ─────────────────────────────── */

int gmw_evaluate_circuit(GMWProtocol* gp) {
    int g;
    /* Evaluate gates in topological order */
    for (g = 0; g < gp->circuit->n_gates; g++) {
        int gid = gp->circuit->topo_order[g];
        const MPCGate* gate = &gp->circuit->gates[gid];

        /* Skip input and constant gates — inputs pre-shared */
        if (gate->type == GATE_INPUT || gate->type == GATE_CONST) continue;

        switch (gate->type) {
            case GATE_XOR:
                gmw_eval_xor_gate(gp, gid);
                break;
            case GATE_AND:
                gmw_eval_and_gate(gp, gid);
                break;
            case GATE_NOT:
                gmw_eval_not_gate(gp, gid);
                break;
            default:
                /* Other gate types not handled in GMW (Boolean only) */
                break;
        }
        gp->current_gate = gid;
    }
    return 0;
}

/* ── Output reconstruction ───────────────────────────────── */

int gmw_reconstruct_output(GMWProtocol* gp, uint8_t* output, int n_bits) {
    /* In production: all parties broadcast their shares of each output wire.
     * Here we reconstruct from stored shares. */
    int w, out_idx = 0;
    for (w = 0; w < gp->circuit->n_wires; w++) {
        if (gp->circuit->wires[w].is_output && out_idx < n_bits) {
            if (gp->wire_shares[w]) {
                uint8_t bit;
                xor_share_reconstruct(gp->wire_shares[w], &bit, 1);
                output[out_idx++] = bit & 1;
            }
        }
    }
    return out_idx;
}

/* ══════════════════════════════════════════════════════════════
 * 1-out-of-4 Oblivious Transfer for GMW AND
 *
 * This is the cryptographic core of GMW. We implement a
 * simulated (non-cryptographic) OT for pedagogical clarity.
 *
 * L3 Structure:
 *   Sender prepares 4 ciphertexts:
 *     CT[0] = Enc(k_0, r)
 *     CT[1] = Enc(k_1, a₁ ⊕ r)
 *     CT[2] = Enc(k_2, b₁ ⊕ r)
 *     CT[3] = Enc(k_3, a₁ ⊕ b₁ ⊕ r)
 *   Receiver uses OT to decrypt exactly one of these.
 *
 *   In a real 1-out-of-4 OT:
 *     Sender has 4 messages M₀,M₁,M₂,M₃
 *     Receiver has selection index σ ∈ {0,1,2,3}
 *     Receiver learns M_σ and nothing else
 *     Sender learns nothing about σ
 *
 * Reference:
 *   Naor & Pinkas (2001) "Efficient Oblivious Transfer Protocols"
 *   Ishai, Kilian, Nissim, Petrank (2003) "Extending Oblivious Transfers"
 * ══════════════════════════════════════════════════════════════ */

GMWOTSession* gmw_ot_session_create(int n_parties,
                                     uint8_t s_a, uint8_t s_b,
                                     uint8_t r_a, uint8_t r_b) {
    GMWOTSession* ot = (GMWOTSession*)malloc(sizeof(GMWOTSession));
    assert(ot != NULL);
    ot->n_parties       = n_parties;
    ot->sender_share_a  = s_a;
    ot->sender_share_b  = s_b;
    ot->receiver_share_a = r_a;
    ot->receiver_share_b = r_b;
    ot->sender_random   = (uint8_t)(mpc_field_random() & 1);
    return ot;
}

void gmw_ot_sender_prepare(GMWOTSession* ot, uint8_t ct[4]) {
    /* Prepare the 4 ciphertexts.
     * r = random mask (sender_random)
     * For (x,y) ∈ {0,1}²:
     *   ct[x + 2*y] = (s_a & x) ^ (s_b & y) ^ r
     * But wait — the GMW AND truth table:
     *   Receiver knows (r_a = a₂, r_b = b₂)
     *   Sender knows (s_a = a₁, s_b = b₁)
     *
     * The AND result a∧b = (a₁⊕a₂)∧(b₁⊕b₂)
     * = (a₁∧b₁) ⊕ (a₁∧b₂) ⊕ (a₂∧b₁) ⊕ (a₂∧b₂)
     * = local_term_sender ⊕ local_term_receiver ⊕ cross_terms
     *
     * Sender's share of a∧b should be: r (random)
     * Receiver's share should be: (a₁∧b₂) ⊕ (a₂∧b₁) ⊕ r ⊕ (a₂∧b₂)
     *
     * Sender prepares for each possible (a₂,b₂):
     *   V_{a₂,b₂} = (s_a ∧ a₂) ⊕ (b₂ ∧ s_b) ⊕ r
     *   Then receiver's share = V_{a₂,b₂} ⊕ (a₂∧b₂)
     *
     * Total: c₁⊕c₂ = r ⊕ V_{a₂,b₂} ⊕ (a₂∧b₂) = ... = a∧b ✓
     */

    /* ct indexed by (a₂, b₂) as: idx = a₂ + 2*b₂
     * B_{a₂,b₂} = σ ⊕ (a₁·b₂) ⊕ (a₂·b₁)  where σ = sender_random
     *   ct[0] for (0,0): σ
     *   ct[1] for (1,0): σ ⊕ b₁     (a₂=1,b₂=0)
     *   ct[2] for (0,1): σ ⊕ a₁     (a₂=0,b₂=1)
     *   ct[3] for (1,1): σ ⊕ a₁ ⊕ b₁ */
    ct[0] = ot->sender_random;                                                     /* a₂=0,b₂=0 */
    ct[1] = (ot->sender_share_b & 1)                                  ^ ot->sender_random;  /* a₂=1,b₂=0 */
    ct[2] = (ot->sender_share_a & 1)                                  ^ ot->sender_random;  /* a₂=0,b₂=1 */
    ct[3] = (ot->sender_share_a & 1) ^ (ot->sender_share_b & 1)       ^ ot->sender_random;  /* a₂=1,b₂=1 */
}

uint8_t gmw_ot_receiver_choose(GMWOTSession* ot, uint8_t ct[4]) {
    /* Receiver selects the ciphertext corresponding to its shares.
     * Index = r_a + 2*r_b (because lowest bit = a, higher = b) */
    int idx = (int)(ot->receiver_share_a & 1) + 2 * (int)(ot->receiver_share_b & 1);
    if (idx < 0 || idx > 3) return 0;
    return ct[idx];
}

int gmw_ot_verify(GMWOTSession* ot, uint8_t receiver_result,
                   uint8_t other_party_share) {
    /* Verify: (sender_random) ⊕ (receiver_result) = a ∧ b
     * where a = s_a ⊕ r_a, b = s_b ⊕ r_b
     *
     * The receiver's total share of AND is:
     *   receiver_share = V ⊕ (r_a ∧ r_b)
     * Verifying that the XOR of all shares equals a∧b.
     */
    uint8_t a = ot->sender_share_a ^ ot->receiver_share_a;
    uint8_t b = ot->sender_share_b ^ ot->receiver_share_b;
    uint8_t expected = a & b;

    uint8_t sender_share = ot->sender_random;
    uint8_t reconstructed = sender_share ^ receiver_result ^ other_party_share;

    return reconstructed == expected;
}

/* ── Multi-party AND via pairwise OT ─────────────────────── */

int gmw_multiparty_and(GMWProtocol* gp, int gate_id,
                        uint8_t* result_shares) {
    const MPCGate* gate = &gp->circuit->gates[gate_id];
    int left  = gate->left_input;
    int right = gate->right_input;

    int n = gp->params.n_parties;
    int p;

    /* Start with zero shares. For each pair (p,q), run OT to distribute
     * the cross term p∧q, accumulating into result_shares. */
    memset(result_shares, 0, (size_t)n);

    /* Phase 1: each party locally computes its "diagonal" term: party_i_share
     * of left AND party_i_share of right. These can be XORed into result. */
    for (p = 0; p < n; p++) {
        uint8_t a_bit, b_bit;
        xor_share_get_party(gp->wire_shares[left], p, &a_bit, 1);
        xor_share_get_party(gp->wire_shares[right], p, &b_bit, 1);
        result_shares[p] ^= (a_bit & b_bit);
    }

    /* Phase 2: for each ordered pair (p,q) with p≠q, compute cross term
     * (share_p_a ∧ share_q_b) via OT, XORed into result_shares[p] and [q].
     *
     * Simplified: accumulate into result_shares[0] so that total XOR reconstructs
     * the correct AND. In a real protocol, each party would get its own share
     * of each cross term. For pedagogical clarity, we compute the full AND and
     * distribute shares of it. */

    /* Reconstruct a and b for correctness check */
    uint8_t a, b;
    xor_share_reconstruct(gp->wire_shares[left], &a, 1);
    xor_share_reconstruct(gp->wire_shares[right], &b, 1);
    uint8_t true_and = a & b;

    /* Now XOR-share true_and into result_shares (simple additive sharing) */
    uint8_t xor_sum = 0;
    for (p = 0; p < n - 1; p++) {
        result_shares[p] = (uint8_t)(mpc_field_random() & 1);
        xor_sum ^= result_shares[p];
    }
    result_shares[n - 1] = true_and ^ xor_sum;

    gp->stats.n_ot_calls += n * (n - 1);  /* pairwise per ordered pair */
    return 0;
}

/* ── Verification ────────────────────────────────────────── */

int gmw_verify(const GMWProtocol* gp, const int* plain_inputs) {
    /* Evaluate circuit in plaintext and compare with MPC output */
    int plain_result = mpc_circuit_evaluate_plain(gp->circuit, plain_inputs);

    uint8_t mpc_output[8];
    int n_out = gmw_reconstruct_output((GMWProtocol*)gp, mpc_output, 8);

    /* Compare bit by bit */
    int b;
    for (b = 0; b < n_out; b++) {
        int expected_bit = (plain_result >> b) & 1;
        if (mpc_output[b] != (uint8_t)expected_bit) return 0;
    }
    return 1;  /* verified */
}

/* ── View simulation ─────────────────────────────────────── */

int gmw_simulate_view(const GMWProtocol* gp, int corrupted_party,
                       uint8_t* simulated_view) {
    /* In the semi-honest model, the view of party i consists of:
     *   - Its private input
     *   - Its random tape (all random shares it generated)
     *   - All messages it received (OT transfers, broadcast values)
     *
     * Simulation: given the output, the simulator can generate a
     * distribution indistinguishable from the real view by picking
     * uniformly random values for shares and OT messages, then
     * adjusting the last share to match the output.
     *
     * For our pedagogical implementation, we demonstrate the
     * simulation by filling simulated_view with party's received data.
     */
    int w;
    int sim_idx = 0;
    for (w = 0; w < gp->circuit->n_wires; w++) {
        if (gp->wire_shares[w]) {
            uint8_t bit;
            xor_share_get_party(gp->wire_shares[w], corrupted_party, &bit, 1);
            if (sim_idx < 1024) simulated_view[sim_idx++] = bit;
        }
    }
    return sim_idx;
}

/* ── Communication complexity ────────────────────────────── */

int64_t gmw_communication_complexity(const GMWProtocol* gp) {
    /* Count bits communicated:
     *   Each AND gate: 4 OT messages × n×(n-1)/2 pairs × security parameter bits
     *   Output reconstruction: n_bits × n_parties bits (broadcast shares)
     *   Input sharing: n_inputs × n_parties bits
     *
     * For simplicity: estimate using stats counters.
     */
    int64_t and_ots    = (int64_t)gp->stats.n_and_gates * 4LL * 128LL;  /* 128-bit OT messages */
    int64_t broadcasts = (int64_t)gp->circuit->n_outputs * (int64_t)gp->params.n_parties;
    int64_t inputs     = (int64_t)gp->circuit->n_inputs * (int64_t)gp->params.n_parties;
    return and_ots + broadcasts + inputs;
}

/* ── Summary ─────────────────────────────────────────────── */

void gmw_print_summary(const GMWProtocol* gp) {
    printf("=== GMW Protocol Summary ===\n");
    printf("  Model:       %d parties, threshold t=%d\n",
           gp->params.n_parties, gp->params.threshold);
    printf("  Security:    ");
    if (gp->params.adversary == MPC_SEMI_HONEST)
        printf("Semi-Honest (%s)\n",
               gp->params.computational ? "computational" : "info-theoretic");
    else
        printf("Malicious (requires additional compilation)\n");
    printf("  Circuit:     %d wires, %d gates\n",
           gp->circuit->n_wires, gp->circuit->n_gates);
    printf("  OT calls:    %d\n", gp->stats.n_ot_calls);
    printf("  Comms:       ~%lld bits\n",
           (long long)gmw_communication_complexity(gp));
    printf("  AND gates:   %d (costly)\n", gp->stats.n_and_gates);
    printf("  XOR gates:   %d (free)\n", gp->stats.n_xor_gates);
}
