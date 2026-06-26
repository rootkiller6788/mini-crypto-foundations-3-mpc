/*
 * gmw_protocol.h -- GMW Protocol (Goldreich-Micali-Wigderson, STOC 1987)
 *
 * L1 Definition:
 *   The GMW protocol is a general MPC protocol for Boolean circuits,
 *   secure against semi-honest adversaries for any number of parties
 *   (dishonest majority: t < n). It uses:
 *     - XOR-based secret sharing for input distribution
 *     - 1-out-of-4 Oblivious Transfer for AND gate evaluation
 *     - Local XOR for XOR gates (free)
 *
 * L2 Core Concepts:
 *   The protocol evaluates a Boolean circuit gate-by-gate:
 *     1. Each party XOR-shares its input bits among all parties
 *     2. For each XOR gate: parties locally XOR their shares (FREE)
 *     3. For each AND gate: parties execute 1-out-of-4 OT protocol
 *     4. Output: parties broadcast shares to reconstruct output
 *
 *   Security intuition:
 *     XOR shares are uniformly random individually, so t < n corrupted
 *     parties see only uniform randomness during the protocol.
 *     For AND gates, the OT protocol ensures the receiver learns only
 *     one of four possible values, simulated by the OT security.
 *
 * L3 Mathematical Structure:
 *   - AND gate truth table: S_a, S_b are shares of a and b
 *     The 4 possible (a,b) pairs map to 4 possible AND results.
 *     The OT sender prepares 4 ciphertexts, one for each (a,b) pair.
 *     The receiver (who knows its shares) selects exactly one.
 *
 * L4 Theorem (GMW Semi-Honest Security):
 *   If the OT protocol is secure against semi-honest adversaries,
 *   then the GMW protocol securely realizes any function f represented
 *   as a Boolean circuit, for any t < n corrupted parties.
 *
 * L5 Algorithm:
 *   GMW_Evaluate(Circuit C, inputs x_1,...,x_n):
 *     1. For each input wire w owned by party P_i:
 *        P_i XOR-shares x_i among all parties
 *     2. For each gate g in topological order:
 *        if g is XOR: each party locally XORs shares
 *        if g is NOT: P_1 flips its share
 *        if g is AND: run 1-out-of-4 OT
 *     3. For each output wire: broadcast shares, reconstruct
 *
 * Complexity:
 *   Communication: O(|C|) OT calls per AND gate
 *   Round complexity: O(depth(C))
 *
 * Reference:
 *   Goldreich, Micali, Wigderson, "How to Play ANY Mental Game",
 *   STOC 1987, pp. 218-229
 *   Goldreich, "Foundations of Cryptography", Vol II, Sec 7.3
 */

#ifndef GMW_PROTOCOL_H
#define GMW_PROTOCOL_H

#include "mpc_common.h"
#include "secret_sharing.h"
#include <stdint.h>

/* ---- GMW Protocol State ---- */
typedef struct {
    MPCSecurityParams   params;        /* security parameters */
    MPCCircuit*         circuit;       /* the Boolean circuit to evaluate */
    XORSharing**        wire_shares;   /* wire_shares[w] for each wire w */
    int                 current_gate;  /* next gate to evaluate */
    MPCStats            stats;         /* protocol statistics */
} GMWProtocol;

/* ---- GMW 1-out-of-4 OT for AND gates ----
 * For an AND gate with inputs a, b (each XOR-shared):
 * Let s_a[i] be party i's share of a, s_b[i] be party i's share of b.
 * Party 1 acts as OT sender, Party 2 as receiver.
 * Sender knows: s_a[1], s_b[1]
 * Receiver knows: s_a[2], s_b[2]
 * OT transfers the correct share of (a AND b) to the receiver.
 *
 * The 4 possible (a,b) values given the known shares:
 *   (s_a[1] XOR s_a[2], s_b[1] XOR s_b[2]) determines a AND b.
 * Sender prepares 4 values, receiver selects by (s_a[2], s_b[2]).
 *
 * For n > 2 parties, OT is run between consecutive pairs.
 */

typedef struct {
    int      n_parties;
    uint8_t  sender_share_a;   /* Party 1's share of input a */
    uint8_t  sender_share_b;   /* Party 1's share of input b */
    uint8_t  receiver_share_a; /* Party 2's share of input a */
    uint8_t  receiver_share_b; /* Party 2's share of input b */
    uint8_t  sender_random;    /* random bit for masking */
} GMWOTSession;

/* ---- GMW Protocol API ---- */

/* Initialize GMW protocol with circuit and security params */
GMWProtocol* gmw_init(const MPCCircuit* circuit,
                      const MPCSecurityParams* params);

/* Party P_i shares its input bits */
int gmw_share_input(GMWProtocol* gp, int party_id,
                    const uint8_t* input_bits, int n_bits);

/* Evaluate the entire circuit gate by gate */
int gmw_evaluate_circuit(GMWProtocol* gp);

/* Evaluate a single XOR gate (local, no communication) */
int gmw_eval_xor_gate(GMWProtocol* gp, int gate_id);

/* Evaluate a single AND gate (uses OT) */
int gmw_eval_and_gate(GMWProtocol* gp, int gate_id);

/* Evaluate a single NOT gate (local, flip one share) */
int gmw_eval_not_gate(GMWProtocol* gp, int gate_id);

/* Reconstruct output: all parties broadcast and XOR */
int gmw_reconstruct_output(GMWProtocol* gp, uint8_t* output, int n_bits);

/* ---- 1-out-of-4 OT for GMW AND gate ----
 * Implements the OT subprotocol for securely computing
 * the AND of two XOR-shared bits.
 */

/* Initialize OT session for an AND gate */
GMWOTSession* gmw_ot_session_create(int n_parties,
                                     uint8_t s_a, uint8_t s_b,
                                     uint8_t r_a, uint8_t r_b);

/* Simulate the OT sender's preparation (4 ciphertexts) */
void gmw_ot_sender_prepare(GMWOTSession* ot,
                           uint8_t ct[4]);

/* Simulate the OT receiver's selection */
uint8_t gmw_ot_receiver_choose(GMWOTSession* ot, uint8_t ct[4]);

/* Verify correctness: the OT-produced shares XOR to correct AND */
int gmw_ot_verify(GMWOTSession* ot, uint8_t receiver_result,
                  uint8_t other_party_share);

/* ---- GMW Protocol Analysis ---- */

/* Verify that the protocol correctly computed the circuit */
int gmw_verify(const GMWProtocol* gp, const int* plain_inputs);

/* Simulate the view of a corrupted party (for security proof) */
int gmw_simulate_view(const GMWProtocol* gp, int corrupted_party,
                      uint8_t* simulated_view);

/* Compute communication complexity of the protocol */
int64_t gmw_communication_complexity(const GMWProtocol* gp);

/* Print protocol summary */
void gmw_print_summary(const GMWProtocol* gp);

/* Free protocol state */
void gmw_free(GMWProtocol* gp);

/* ---- Multi-party AND evaluation via pairwise OT ----
 * For n > 2 parties: each pair runs OT for their shares,
 * resulting in additive shares of the AND product.
 */

int gmw_multiparty_and(GMWProtocol* gp, int gate_id,
                       uint8_t* result_shares);

#endif /* GMW_PROTOCOL_H */
