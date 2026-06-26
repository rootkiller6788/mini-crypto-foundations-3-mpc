/**
 * @file dishonest_majority.h
 * @brief Dishonest-Majority MPC Protocols (GMW, Yao-based)
 *
 * When the adversary may corrupt up to n-1 parties, only computational
 * security is achievable. This requires cryptographic primitives:
 * Oblivious Transfer (OT), commitments, pseudo-random functions.
 *
 * Core References:
 *   - Yao (1982, 1986): "Protocols for Secure Computations" (Garbled Circuits)
 *   - Goldreich, Micali, Wigderson (1987): "How to Play Any Mental Game"
 *   - Lindell & Pinkas (2009): "A Proof of Security of Yao's Protocol"
 *
 * Key Limitation (Cleve 1986): For dishonest majority (t ≥ n/2), fairness
 * is impossible in general. An adversary controlling n-1 parties can always
 * abort after learning its output, preventing honest parties from receiving
 * theirs. The best achievable notion is "security with abort."
 *
 * Knowledge Coverage:
 *   L4: Impossibility of IT dishonest majority, OT necessity
 *   L5: GMW gate evaluation, OT-based multiplication, Beaver triples
 *   L6: Boolean circuit evaluation, Yao's garbled circuits
 *   L7: Applications: secure comparison (millionaires)
 */

#ifndef DISHONEST_MAJORITY_H
#define DISHONEST_MAJORITY_H

#include "mpc_core.h"
#include "secret_sharing.h"
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* ================================================================
 * GMW Protocol: Boolean Circuit Evaluation (t ≤ n-1)
 * ================================================================ */

/**
 * GMW wire: holds a boolean value shared among parties using
 * additive secret sharing over GF(2) (XOR shares).
 *
 * In GMW, each wire w holds value v ∈ {0,1} shared as:
 *   v = share_0 ⊕ share_1 ⊕ ... ⊕ share_{n-1}
 * where party i knows share_i.
 *
 * Each share individually is uniformly random, giving
 * information-theoretic privacy for each wire. However, the
 * protocol as a whole requires computational assumptions
 * because OT is used for multiplication (AND gates).
 */
typedef struct {
    uint8_t  shares[MPC_MAX_PARTIES];  /**< Bit shares, one per party */
    uint32_t num_parties;              /**< Number of parties with shares */
} gmw_wire_t;

/**
 * GMW gate types for Boolean circuits.
 */
typedef enum {
    GMW_GATE_INPUT  = 0,  /**< Input: party provides bit value */
    GMW_GATE_XOR    = 1,  /**< XOR gate: z = x ⊕ y (FREE, local) */
    GMW_GATE_AND    = 2,  /**< AND gate: z = x ∧ y (requires OT) */
    GMW_GATE_NOT    = 3,  /**< NOT gate: z = ¬x (FREE, local) */
    GMW_GATE_OR     = 4,  /**< OR gate: z = x ∨ y (AND of complements) */
    GMW_GATE_NAND   = 5,  /**< NAND gate: universal, requires OT */
    GMW_GATE_OUTPUT = 6   /**< Output: parties reveal shares */
} gmw_gate_type_t;

/**
 * GMW circuit gate description.
 */
typedef struct {
    gmw_gate_type_t type;       /**< Gate operation */
    uint32_t        input_a;    /**< First input wire index */
    uint32_t        input_b;    /**< Second input wire index */
    uint32_t        output;     /**< Output wire index */
    uint32_t        owner;      /**< Owner for input gates */
} gmw_gate_t;

/** Maximum gates and wires */
#define GMW_MAX_GATES  256
#define GMW_MAX_WIRES  256

/**
 * GMW protocol state.
 *
 * The GMW protocol evaluates Boolean circuits using:
 *   - Additive XOR sharing for all wires
 *   - 1-out-of-2 OT for AND gate evaluation
 *   - Local computation for XOR and NOT gates
 */
typedef struct {
    mpc_instance_t  mpc;                 /**< MPC configuration */
    gmw_gate_t      gates[GMW_MAX_GATES];     /**< Circuit gates */
    uint32_t        num_gates;           /**< Number of gates */
    gmw_wire_t      wires[GMW_MAX_WIRES];     /**< Wire shares */
    uint32_t        num_wires;           /**< Number of wires */
    bool            is_semi_honest;      /**< Semi-honest flag */
    uint32_t        current_gate;        /**< Current gate index */

    /* Communication counters (simulated) */
    uint32_t        ot_count;            /**< Number of OT invocations */
    uint32_t        msg_count;           /**< Total messages */
} gmw_protocol_t;

/* ================================================================
 * L4: Fundamental Laws — Dishonest Majority Bounds
 * ================================================================ */

/**
 * Initialize a GMW protocol instance.
 *
 * GMW works for ANY threshold t < n (up to n-1 corruptions).
 * However, for t ≥ n/2, only security-with-abort is achievable.
 *
 * THEOREM (GMW 1987): For every efficiently computable n-party
 * functionality f, there exists a protocol that securely computes
 * f against t < n semi-honest (or t < n malicious with ZK)
 * corruptions, assuming the existence of Oblivious Transfer.
 *
 * @param proto  GMW protocol to initialize
 * @param inst   MPC instance
 * @return true on success
 */
bool gmw_init(gmw_protocol_t *proto, const mpc_instance_t *inst);

/**
 * Verify the impossibility of information-theoretic security
 * for dishonest majority.
 *
 * THEOREM (Cleve 1986, generalized): For any MPC protocol computing
 * the XOR function with t ≥ n/2 corruptions, fairness is impossible
 * without setup assumptions. The adversary can always abort after
 * learning the output, denying honest parties the result.
 *
 * More generally: information-theoretic MPC with guaranteed output
 * delivery requires honest majority (t < n/2 with broadcast or
 * t < n/3 without broadcast).
 *
 * @param n  Number of parties
 * @param t  Corruption threshold
 * @return true if information-theoretic security is impossible
 */
bool dm_info_theoretic_impossible(uint32_t n, uint32_t t);

/**
 * Check the Cleve fairness impossibility.
 *
 * THEOREM (Cleve 1986): For t ≥ n/2, fair two-party (n=2) computation
 * of boolean functions is impossible in the plain model. There exists
 * an adversarial strategy that learns the output while preventing the
 * honest party from learning it, with probability at least 1/2.
 *
 * This generalizes to n-party with t ≥ n/2.
 *
 * @param n  Number of parties
 * @param t  Threshold
 * @return true if fairness is provably impossible
 */
bool dm_cleve_fairness_impossible(uint32_t n, uint32_t t);

/* ================================================================
 * L5: GMW Core Operations
 * ================================================================ */

/**
 * XOR of two shared bits: [z] = [x] ⊕ [y].
 *
 * Each party i locally XORs their shares:
 *   share_i(z) = share_i(x) ⊕ share_i(y)
 *
 * This is FREE — no communication or cryptographic operations needed.
 * The correctness follows from the linearity of XOR:
 *   z = (⊕_i share_i(x)) ⊕ (⊕_j share_j(y)) = ⊕_k (share_k(x) ⊕ share_k(y))
 *
 * @param proto   GMW protocol state
 * @param wire_z  Output wire index
 * @param wire_x  First operand wire index
 * @param wire_y  Second operand wire index
 * @return true
 */
bool gmw_xor(gmw_protocol_t *proto,
              uint32_t wire_z, uint32_t wire_x, uint32_t wire_y);

/**
 * NOT of a shared bit: [z] = ¬[x].
 *
 * Only one party (e.g., party 0) flips their share:
 *   share_0(z) = ¬share_0(x)
 *   share_i(z) = share_i(x) for i > 0
 *
 * This works because: (¬share_0) ⊕ share_1 ⊕ ... = ¬(share_0 ⊕ share_1 ⊕ ...)
 *
 * Also FREE — no communication needed.
 *
 * @param proto   GMW protocol state
 * @param wire_z  Output wire index
 * @param wire_x  Operand wire index
 * @return true
 */
bool gmw_not(gmw_protocol_t *proto,
              uint32_t wire_z, uint32_t wire_x);

/**
 * AND of two shared bits: [z] = [x] ∧ [y].
 *
 * THIS IS THE KEY NON-TRIVIAL OPERATION IN GMW — it requires OT.
 *
 * GMW AND Protocol (4-party correctness, simplified 2-party view):
 *
 * Let x = x_1 ⊕ x_2 and y = y_1 ⊕ y_2.
 * Then x ∧ y = (x_1⊕x_2) ∧ (y_1⊕y_2)
 *            = x_1∧y_1 ⊕ x_1∧y_2 ⊕ x_2∧y_1 ⊕ x_2∧y_2
 *
 * Parties P1 and P2 can locally compute x_1∧y_1 and x_2∧y_2.
 * The cross terms x_1∧y_2 and x_2∧y_1 require OT:
 *
 * For x_1∧y_2: P1 has x_1, P2 has y_2.
 *   P1 uses OT with inputs (r, r⊕x_1) where r is random
 *   P2 selects based on y_2: gets r if y_2=0, r⊕x_1 if y_2=1
 *   P2's result = r ⊕ (x_1∧y_2)
 *   P1 stores r as its share of the cross term
 *
 * Similarly for x_2∧y_1 (reversed roles).
 *
 * Total communication: O(n²) OT invocations per AND gate.
 *
 * THEOREM: Assuming secure OT, the GMW AND protocol privately
 * computes [x∧y] from [x] and [y] against t < n semi-honest
 * adversaries.
 *
 * @param proto   GMW protocol state
 * @param wire_z  Output wire index
 * @param wire_x  First operand wire index
 * @param wire_y  Second operand wire index
 * @param seed    Random seed for OT simulation
 * @return true if AND evaluation succeeded
 */
bool gmw_and(gmw_protocol_t *proto,
              uint32_t wire_z, uint32_t wire_x, uint32_t wire_y,
              uint64_t seed);

/**
 * OR gate: [z] = [x] ∨ [y] = ¬(¬[x] ∧ ¬[y]).
 *
 * Implemented via De Morgan's law using AND.
 *
 * @param proto   GMW protocol state
 * @param wire_z  Output wire index
 * @param wire_x  First operand wire index
 * @param wire_y  Second operand wire index
 * @param seed    Random seed
 * @return true
 */
bool gmw_or(gmw_protocol_t *proto,
             uint32_t wire_z, uint32_t wire_x, uint32_t wire_y,
             uint64_t seed);

/**
 * NAND gate: [z] = ¬([x] ∧ [y]).
 *
 * Universal gate — any Boolean function can be built from NAND.
 * Standard in Yao's garbled circuits.
 *
 * @param proto   GMW protocol state
 * @param wire_z  Output wire index
 * @param wire_x  First operand wire index
 * @param wire_y  Second operand wire index
 * @param seed    Random seed
 * @return true
 */
bool gmw_nand(gmw_protocol_t *proto,
               uint32_t wire_z, uint32_t wire_x, uint32_t wire_y,
               uint64_t seed);

/**
 * Input sharing: a party shares its private bit.
 *
 * Party i picks random bits r_0, ..., r_{i-1}, r_{i+1}, ..., r_{n-1}
 * and sets its own share as: r_i = input ⊕ (⊕_{j≠i} r_j)
 * Then distributes r_j to party j.
 *
 * @param proto   GMW protocol state
 * @param wire    Wire index
 * @param bit     Private input bit (0 or 1)
 * @param owner   Party providing the input
 * @param seed    Random seed
 * @return true
 */
bool gmw_input_share(gmw_protocol_t *proto,
                      uint32_t wire, uint8_t bit,
                      uint32_t owner, uint64_t seed);

/**
 * Output reveal: all parties broadcast their shares;
 * the result is the XOR of all shares.
 *
 * In the malicious model, each party must also prove the
 * correctness of its share (e.g., via ZK proof). In the
 * semi-honest model, simple XOR suffices.
 *
 * @param proto   GMW protocol state
 * @param wire    Wire index
 * @param output  Output: revealed bit value
 * @return true
 */
bool gmw_output_reveal(gmw_protocol_t *proto,
                        uint32_t wire, uint8_t *output);

/* ================================================================
 * GMW Circuit Builder and Evaluator
 * ================================================================ */

/**
 * Add a gate to the GMW circuit.
 *
 * @param proto  GMW protocol
 * @param type   Gate type
 * @param in_a   First input wire
 * @param in_b   Second input wire
 * @param out    Output wire
 * @param owner  Input owner
 * @return true on success
 */
bool gmw_add_gate(gmw_protocol_t *proto,
                   gmw_gate_type_t type,
                   uint32_t in_a, uint32_t in_b, uint32_t out,
                   uint32_t owner);

/**
 * Evaluate all gates in topological order.
 *
 * XOR and NOT gates are free (local).
 * AND/NAND/OR gates invoke OT.
 *
 * @param proto  GMW protocol with gates
 * @param seed   Random seed for OT gates
 * @return true on success
 */
bool gmw_evaluate_circuit(gmw_protocol_t *proto, uint64_t seed);

/**
 * Get communication statistics.
 *
 * @param proto       GMW protocol
 * @param ot_count    Output: total OT invocations
 * @param msg_count   Output: total messages
 */
void gmw_stats(const gmw_protocol_t *proto, uint32_t *ot_count,
               uint32_t *msg_count);

/* ================================================================
 * OT Simulation for Dishonest Majority
 * ================================================================ */

/**
 * 1-out-of-2 Oblivious Transfer (OT) — the essential cryptographic
 * primitive for dishonest-majority MPC.
 *
 * OT(m_0, m_1; choice_bit) → m_{choice_bit}
 *
 * The sender inputs two messages m_0, m_1. The receiver inputs
 * a choice bit b ∈ {0,1}. The receiver learns m_b but nothing
 * about m_{1-b}. The sender learns nothing about b.
 *
 * IMPOSSIBILITY WITHOUT SETUP (Impagliazzo & Rudich 1989):
 * OT cannot be realized from one-way functions alone in the
 * plain model. It requires either:
 *   - A trusted setup (common reference string)
 *   - Specific number-theoretic assumptions (DDH, QR, LWE)
 *   - A random oracle
 *
 * This implementation simulates OT using a PRF-based construction
 * with random oracle assumption for educational purposes.
 *
 * THEOREM (Kilian 1988): OT is complete for secure two-party
 * computation — any functionality can be reduced to OT.
 *
 * For real deployments: use Naor-Pinkas (DDH-based), Peikert-Vaikuntanathan-Waters (LWE-based), or Chou-Orlandi (OT extension).
 *
 * @param m0       Sender's first message
 * @param m1       Sender's second message
 * @param choice   Receiver's choice bit (0 or 1)
 * @param output   Output: m_{choice}
 * @param seed     Random seed for simulation
 */
void dm_simulate_ot(const mpc_field_element_t *m0,
                     const mpc_field_element_t *m1,
                     uint8_t choice,
                     mpc_field_element_t *output,
                     uint64_t seed);

/**
 * OT extension: efficiently generate many OT instances from
 * a small number of "base" OTs.
 *
 * THEOREM (Ishai, Kilian, Nissim, Petrank 2003; Beaver 1996):
 * λ base OTs can be extended to poly(λ) OTs using only
 * symmetric-key operations, dramatically reducing the public-key
 * overhead of OT-based MPC.
 *
 * @param base_ot_count  Number of base OTs
 * @param extend_count   Number of OTs to generate
 * @param seed           Random seed
 * @return Number of OTs available after extension
 */
uint32_t dm_ot_extension(uint32_t base_ot_count,
                          uint32_t extend_count,
                          uint64_t seed);

/* ================================================================
 * Beaver Triples (Preprocessing for efficient multiplication)
 * ================================================================ */

/**
 * A Beaver triple is a triple (a, b, c) where c = a·b (mod p),
 * with a and b random and unknown to any single party.
 *
 * Beaver triples enable non-interactive multiplication in MPC:
 *   [x]·[y] = [c] + [x-a]·[b] + [a]·[y-b] - [x-a]·[y-b]
 * where [x-a] and [y-b] are opened (safe because a,b mask x,y).
 *
 * Only local computation AND a single opening per multiplication!
 * This transforms the online phase of MPC from interactive
 * (OT-based) to almost non-interactive.
 *
 * Beaver, D. (1991): "Efficient Multiparty Protocols Using Circuit
 * Randomization." CRYPTO '91.
 *
 * @param a   Output: random value a
 * @param b   Output: random value b
 * @param c   Output: c = a·b mod p
 * @param prime  Field prime
 * @param seed   Random seed
 */
void dm_beaver_triple(mpc_field_element_t *a,
                       mpc_field_element_t *b,
                       mpc_field_element_t *c,
                       const mpc_field_element_t *prime,
                       uint64_t seed);

/**
 * Multiply two additively shared values using a Beaver triple.
 *
 * Input: [x] and [y] as additive shares over GF(p)
 * Beaver triple: ([a], [b], [c]) where c = a·b
 *
 * Protocol:
 *   1. Parties locally compute [d] = [x] - [a], [e] = [y] - [b]
 *   2. Parties open d and e (broadcast shares, sum them)
 *   3. Parties locally compute [z] = [c] + e·[a] + d·[b] + d·e
 *      (Party 0 adds d·e, which is public)
 *
 * Correctness: z = c + e·a + d·b + d·e
 *                = a·b + (y-b)·a + (x-a)·b + (x-a)(y-b)
 *                = a·b + y·a - b·a + x·b - a·b + xy - x·b - y·a + a·b
 *                = xy
 *
 * @param result   Output: share of x·y
 * @param share_x  Party's share of x
 * @param share_y  Party's share of y
 * @param share_a  Party's share of a
 * @param share_b  Party's share of b
 * @param share_c  Party's share of c
 * @param d        Public value d = x - a
 * @param e        Public value e = y - b
 * @param prime    Field prime
 * @param party0   Whether this is party 0 (adds d·e)
 */
void dm_beaver_multiply(mpc_field_element_t *result,
                         const mpc_field_element_t *share_x,
                         const mpc_field_element_t *share_y,
                         const mpc_field_element_t *share_a,
                         const mpc_field_element_t *share_b,
                         const mpc_field_element_t *share_c,
                         const mpc_field_element_t *d,
                         const mpc_field_element_t *e,
                         const mpc_field_element_t *prime,
                         bool party0);

/* ================================================================
 * L4: GMW Completeness and Security Theorems
 * ================================================================ */

/**
 * Verify the GMW completeness conditions.
 *
 * THEOREM (GMW 1987, Completeness): For any efficiently computable
 * n-party functionality f represented as a Boolean circuit C, and
 * for any t < n, there exists a protocol Π that securely computes
 * f in the presence of t semi-honest adversaries, assuming the
 * existence of Oblivious Transfer.
 *
 * This theorem establishes that GMW (and by extension, any OT-based
 * MPC) is complete for all efficiently computable functionalities.
 *
 * @param proto    GMW protocol state
 * @param n_gates  Number of gates
 * @return true if GMW completeness conditions hold
 */
bool gmw_verify_completeness(const gmw_protocol_t *proto, uint32_t n_gates);

/**
 * Compare honest vs dishonest majority feasibility.
 *
 * Returns a comprehensive analysis of what is achievable:
 *
 *   t < n/3: IT + guaranteed delivery + no broadcast needed (CCD)
 *   t < n/2: IT + guaranteed delivery + broadcast (BGW)
 *   t < n/2: Computational + fairness (with setup)
 *   t < n:   Computational + security-with-abort (GMW/Yao)
 *   t = n-1: Computational + unfair output only (two-party)
 *
 * @param n              Number of parties
 * @param t              Threshold
 * @param has_broadcast  Whether broadcast is available
 * @param has_setup      Whether trusted setup is available
 * @return Best achievable majority type
 */
mpc_majority_type_t dm_compare_feasibility(uint32_t n, uint32_t t,
                                             bool has_broadcast,
                                             bool has_setup);

/* ================================================================
 * Yao's Garbled Circuits (for completeness, 2-party dishonest)
 * ================================================================ */

/**
 * Garbled circuit truth table entry.
 *
 * In Yao's protocol, each wire has two random labels (for 0 and 1).
 * A gate is "garbled" by encrypting the output labels under the
 * input labels. The evaluator, having one label per input wire,
 * can decrypt exactly one output label per gate.
 *
 * This is the standard paradigm for two-party dishonest-majority MPC.
 */
typedef struct {
    uint8_t label_0[32];  /**< Label for wire value 0 */
    uint8_t label_1[32];  /**< Label for wire value 1 */
} garbled_wire_t;

/** Garbled gate with 4 ciphertexts */
typedef struct {
    uint8_t table[4][32];  /**< 4 ciphertexts (one per input combination) */
    uint32_t input_a_wire; /**< First input wire index */
    uint32_t input_b_wire; /**< Second input wire index */
    uint32_t output_wire;  /**< Output wire index */
    uint8_t  gate_type;    /**< Gate type (0=AND, 1=XOR, 2=OR) */
} garbled_gate_t;

/** Maximum wires and gates for garbled circuits */
#define GC_MAX_WIRES  128
#define GC_MAX_GATES  128

/**
 * Complete garbled circuit structure.
 */
typedef struct {
    garbled_wire_t wires[GC_MAX_WIRES];      /**< Wire labels */
    uint32_t       num_wires;                 /**< Number of wires */
    garbled_gate_t gates[GC_MAX_GATES];       /**< Garbled gates */
    uint32_t       num_gates;                 /**< Number of gates */
    uint32_t       output_wires[GC_MAX_WIRES];/**< Output wire indices */
    uint32_t       num_outputs;               /**< Number of output wires */
    mpc_field_element_t prime;                /**< Field prime */
} garbled_circuit_t;

/**
 * Garble a Boolean circuit.
 *
 * The garbler:
 *   1. Assigns two random labels to each wire (one for value 0, one for 1)
 *   2. For each gate, encrypts the output label under the input labels:
 *      Enc(label_a^v_a, label_b^v_b, label_output^{g(v_a,v_b)})
 *   3. Permutes the 4 ciphertexts (point-and-permute optimization)
 *   4. Sends garbled circuit + own input label to evaluator
 *
 * THEOREM (Yao 1986, Lindell-Pinkas 2009): Assuming a PRF and OT,
 * Yao's garbled circuit protocol securely computes any Boolean
 * function in the semi-honest model against a single corruption.
 *
 * @param gc         Output: garbled circuit
 * @param gates      Plain circuit gates
 * @param num_gates  Number of gates
 * @param inputs     Number of input wires
 * @param outputs    Number of output wires
 * @param seed       Random seed for labels
 * @return true on success
 */
bool dm_garble_circuit(garbled_circuit_t *gc,
                        const gmw_gate_t *gates,
                        uint32_t num_gates,
                        uint32_t inputs,
                        uint32_t outputs,
                        uint64_t seed);

/**
 * Evaluate a garbled circuit.
 *
 * The evaluator:
 *   1. Receives garbled circuit + one label per input wire (via OT)
 *   2. For each gate, tries to decrypt using input labels
 *      (only one of 4 ciphertexts will decrypt correctly)
 *   3. Obtains output labels, maps them back to bits
 *
 * @param output     Output bits
 * @param gc         Garbled circuit
 * @param input_labels  Input labels (one per evaluator's input wire)
 * @param seed       Seed for evaluation
 * @return true on success
 */
bool dm_evaluate_garbled(uint8_t *output,
                          const garbled_circuit_t *gc,
                          const uint8_t *input_labels,
                          uint64_t seed);

/**
 * Print garbled circuit summary.
 *
 * @param gc  Garbled circuit
 */
void dm_print_garbled_summary(const garbled_circuit_t *gc);

#endif /* DISHONEST_MAJORITY_H */
