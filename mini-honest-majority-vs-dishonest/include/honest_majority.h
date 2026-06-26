/**
 * @file honest_majority.h
 * @brief Honest-Majority MPC Protocols (BGW, CCD)
 *
 * When an honest majority of parties is guaranteed (t < n/2 or t < n/3),
 * information-theoretically secure MPC is possible. This header defines
 * the protocols that achieve this.
 *
 * Core References:
 *   - Ben-Or, Goldwasser, Wigderson (1988): "Completeness Theorems for
 *     Non-Cryptographic Fault-Tolerant Distributed Computation" [BGW]
 *   - Chaum, Crépeau, Damgård (1988): "Multiparty Unconditionally Secure
 *     Protocols" [CCD]
 *
 * Key Distinction:
 *   - BGW: t < n/2 with private channels + broadcast
 *          Achieves information-theoretic security
 *   - CCD: t < n/3 with private channels only (no broadcast needed)
 *          Also achieves information-theoretic security
 *
 * The critical insight: honest majority enables error correction of
 * malicious behavior via Reed-Solomon decoding. Shares form codewords
 * of an RS code, and t < n/2 or t < n/3 guarantees unique decoding.
 *
 * Knowledge Coverage:
 *   L4: BGW/CCD completeness theorems, t < n/2 and t < n/3 bounds
 *   L5: BGW multiplication with degree reduction, verifiable sharing
 *   L6: Arithmetic circuit evaluation, secure sum/comparison/sorting
 */

#ifndef HONEST_MAJORITY_H
#define HONEST_MAJORITY_H

#include "mpc_core.h"
#include "secret_sharing.h"
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* ================================================================
 * BGW Protocol: Arithmetic Circuit Evaluation (t < n/2)
 * ================================================================ */

/**
 * BGW circuit wire: represents a value shared among parties.
 *
 * In BGW, each wire in the arithmetic circuit holds a value
 * that is (t, n)-shared using Shamir's scheme. Operations:
 *   - Addition: Free (linearity of polynomial addition)
 *   - Multiplication: Requires degree reduction (resharing)
 *   - Multiplication by constant: Free (linearity)
 */
typedef struct {
    mpc_share_t     shares[MPC_MAX_PARTIES];  /**< Shares held by parties */
    uint32_t        num_shares;               /**< Number of shares */
    uint32_t        degree;                   /**< Current polynomial degree */
    mpc_field_element_t prime;               /**< Field prime */
} bgw_wire_t;

/**
 * BGW gate types for arithmetic circuits over GF(p).
 */
typedef enum {
    BGW_GATE_INPUT  = 0,  /**< Input gate: party provides its input */
    BGW_GATE_ADD    = 1,  /**< Addition gate: z = x + y (mod p) */
    BGW_GATE_SUB    = 2,  /**< Subtraction gate: z = x - y (mod p) */
    BGW_GATE_MUL    = 3,  /**< Multiplication gate: z = x * y (mod p) */
    BGW_GATE_CMUL   = 4,  /**< Constant multiplication: z = c * x */
    BGW_GATE_CADD   = 5,  /**< Constant addition: z = x + c */
    BGW_GATE_OUTPUT = 6   /**< Output gate: reconstruct and reveal */
} bgw_gate_type_t;

/**
 * BGW arithmetic circuit description.
 */
typedef struct {
    bgw_gate_type_t type;         /**< Gate operation */
    uint32_t        input_a;      /**< First input wire index */
    uint32_t        input_b;      /**< Second input wire index (unused for INPUT/CMUL) */
    uint32_t        output;       /**< Output wire index */
    mpc_field_element_t constant; /**< Constant value for C-add/C-mul */
    uint32_t        owner;        /**< For INPUT gates: which party provides value */
} bgw_gate_t;

/** Maximum number of gates in a BGW circuit */
#define BGW_MAX_GATES  256

/** Maximum number of wires */
#define BGW_MAX_WIRES  256

/**
 * Complete BGW protocol state.
 *
 * Captures the full execution state of a BGW MPC protocol:
 * the arithmetic circuit, all wire shares, and party states.
 */
typedef struct {
    mpc_instance_t  mpc;              /**< MPC configuration */
    bgw_gate_t      gates[BGW_MAX_GATES];  /**< Circuit gates */
    uint32_t        num_gates;        /**< Number of gates */
    bgw_wire_t      wires[BGW_MAX_WIRES];  /**< Wire share values */
    uint32_t        num_wires;        /**< Number of wires */
    bool            is_semi_honest;   /**< Semi-honest mode flag */
    uint32_t        current_gate;     /**< Currently executing gate index */
} bgw_protocol_t;

/* ================================================================
 * L4: Fundamental Laws — BGW Protocol Operations
 * ================================================================ */

/**
 * Initialize a BGW protocol instance.
 *
 * Sets up the MPC environment with honest majority parameters.
 * Validates: t < n/2 (for BGW with broadcast).
 *
 * THEOREM (BGW 1988): For any arithmetic circuit C over GF(p) and
 * t < n/2, there exists an information-theoretically secure MPC
 * protocol computing C in the semi-honest model. For the malicious
 * model, the same bound holds with verifiable secret sharing.
 *
 * @param proto    BGW protocol to initialize
 * @param inst     MPC instance (must have honest majority)
 * @return true if initialized successfully
 */
bool bgw_init(bgw_protocol_t *proto, const mpc_instance_t *inst);

/**
 * Verify the BGW honest majority precondition.
 *
 * Checks: t < n/2 for BGW with broadcast, or t < n/3 for CCD without.
 *
 * @param inst  MPC instance
 * @param has_broadcast  Whether broadcast is available
 * @return true if precondition holds
 */
bool bgw_check_majority_precondition(const mpc_instance_t *inst,
                                      bool has_broadcast);

/* ================================================================
 * L5: BGW Core Operations
 * ================================================================ */

/**
 * Input sharing: a party shares its private input value using
 * Shamir's (t, n)-threshold scheme.
 *
 * The input owner generates a random degree-t polynomial P where
 * P(0) = input_value, then distributes P(i) to party i.
 *
 * In the malicious model, this requires verifiable secret sharing
 * to ensure the dealer cannot distribute inconsistent shares.
 *
 * @param proto       BGW protocol state
 * @param wire_idx    Wire index to store the shares
 * @param input_value The private input to share
 * @param owner_id    The party providing the input
 * @param seed        Random seed for polynomial
 * @return true if sharing succeeded
 */
bool bgw_input_share(bgw_protocol_t *proto,
                      uint32_t wire_idx,
                      const mpc_field_element_t *input_value,
                      uint32_t owner_id,
                      uint64_t seed);

/**
 * Addition on shared values: computes [z] = [x] + [y].
 *
 * Each party i locally adds their shares:
 *   share_i(z) = share_i(x) + share_i(y)  (mod p)
 *
 * This is FREE in BGW — no communication needed! The linearity of
 * Shamir sharing ensures that the sum of degree-t shares of x and y
 * is a valid degree-t share of x+y.
 *
 * LEMMA (Linearity): If share_i(x) = P_x(i) and share_i(y) = P_y(i)
 * where P_x, P_y are degree-t polynomials, then
 * share_i(x) + share_i(y) = (P_x + P_y)(i) which is a degree-t polynomial
 * with (P_x + P_y)(0) = P_x(0) + P_y(0) = x + y.
 *
 * @param proto     BGW protocol state
 * @param wire_out  Output wire index
 * @param wire_a    First operand wire index
 * @param wire_b    Second operand wire index
 * @return true
 */
bool bgw_add(bgw_protocol_t *proto,
              uint32_t wire_out, uint32_t wire_a, uint32_t wire_b);

/**
 * Subtraction on shared values: computes [z] = [x] - [y].
 *
 * Same as addition: local computation, no communication.
 *
 * @param proto     BGW protocol state
 * @param wire_out  Output wire index
 * @param wire_a    First operand wire index
 * @param wire_b    Second operand wire index
 * @return true
 */
bool bgw_sub(bgw_protocol_t *proto,
              uint32_t wire_out, uint32_t wire_a, uint32_t wire_b);

/**
 * Multiplication by constant: computes [z] = c · [x].
 *
 * Each party i locally multiplies: share_i(z) = c · share_i(x) (mod p)
 *
 * This is also FREE. The polynomial c·P_x has the same degree as P_x.
 *
 * @param proto     BGW protocol state
 * @param wire_out  Output wire index
 * @param wire_a    Operand wire index
 * @param constant  Constant multiplier
 * @return true
 */
bool bgw_cmul(bgw_protocol_t *proto,
               uint32_t wire_out, uint32_t wire_a,
               const mpc_field_element_t *constant);

/**
 * Multiplication of two shared values: computes [z] = [x] · [y].
 *
 * THIS IS THE KEY NON-TRIVIAL OPERATION IN BGW.
 *
 * Problem: If [x] and [y] are shared with degree-t polynomials,
 * then xy = (Σ degradee-t shares of x) · (Σ degradee-t shares of y),
 * which yields a degree-2t polynomial. But we need degree-t for
 * information-theoretic security (t < n/2 means 2t < n, so n parties
 * still suffice to determine the polynomial, but degree-t is needed
 * for the next multiplication).
 *
 * BGW Multiplication Protocol (Degree Reduction):
 *   1. Each party i locally multiplies: z_i = x_i · y_i (mod p)
 *   2. These {z_i} lie on a degree-2t polynomial Q(x) with Q(0) = x·y
 *   3. Each party i reshare z_i using a degree-t polynomial R_i
 *      and distribute R_i(j) to party j
 *   4. Party j computes w_j = Σ_i λ_i(0) · R_i(j) where λ_i are
 *      Lagrange coefficients for interpolation at 0
 *   5. The {w_j} lie on a degree-t polynomial with w(0) = x·y = Q(0)
 *
 * Communication: O(n²) field elements.
 *
 * THEOREM (BGW Multiplication): If t < n/2, then after the resharing
 * protocol, all honest parties hold a valid degree-t Shamir sharing
 * of x·y. The protocol is information-theoretically secure against
 * t semi-honest adversaries.
 *
 * @param proto     BGW protocol state
 * @param wire_out  Output wire index
 * @param wire_a    First operand wire index
 * @param wire_b    Second operand wire index
 * @param seed      Random seed for resharing polynomials
 * @return true if multiplication succeeded
 */
bool bgw_mul(bgw_protocol_t *proto,
              uint32_t wire_out, uint32_t wire_a, uint32_t wire_b,
              uint64_t seed);

/**
 * Output reconstruction: reveal the shared value [x] to all parties.
 *
 * All parties broadcast their shares. Each party collects n shares
 * and uses Lagrange interpolation to reconstruct the secret.
 * In the malicious model, error correction is applied to handle
 * corrupted shares (Reed-Solomon decoding).
 *
 * @param proto     BGW protocol state
 * @param wire_idx  Wire to reveal
 * @param output    Output: the reconstructed value
 * @return true if reconstruction succeeded
 */
bool bgw_output_reveal(bgw_protocol_t *proto,
                        uint32_t wire_idx,
                        mpc_field_element_t *output);

/* ================================================================
 * BGW Degree Reduction (Resharing Subprotocol)
 * ================================================================ */

/**
 * Perform degree reduction on a set of shares.
 *
 * Input: shares of a value v under a degree-d polynomial (d > t)
 * Output: shares of v under a degree-t polynomial (t < n/2)
 *
 * This is the core subroutine used in BGW multiplication
 * and other non-linear operations. The technique is:
 *
 * 1. Each party i generates a random degree-t polynomial R_i
 *    where R_i(0) = share_i(v)
 * 2. Party i distributes R_i(j) to party j (for all j)
 * 3. Party j computes new_share_j = Σ_i λ_i · R_i(j)
 *    where λ_i are public Lagrange coefficients
 *
 * Security: t < n/2 ensures that the adversary's t shares reveal
 * nothing beyond the final degree-t sharing. The intermediate
 * degree-d polynomial may leak, but degree reduction re-blinds it.
 *
 * THEOREM: The degree reduction protocol is perfectly secure
 * against t < n/2 semi-honest adversaries.
 *
 * @param proto    BGW protocol state
 * @param shares   Input shares (degree-d polynomial, d > t)
 * @param n_shares Number of shares
 * @param degree   Current degree
 * @param target_degree  Target degree (typically t)
 * @param seed     Random seed for resharing
 * @return true if reduction succeeded
 */
bool bgw_degree_reduce(bgw_protocol_t *proto,
                        mpc_share_t *shares,
                        uint32_t n_shares,
                        uint32_t degree,
                        uint32_t target_degree,
                        uint64_t seed);

/* ================================================================
 * BGW with Malicious Security (Verifiable Secret Sharing)
 * ================================================================ */

/**
 * Verifiable Secret Sharing (VSS): a dealer commits to a polynomial
 * such that any t+1 honest parties can later verify correct sharing.
 *
 * BGW-VSS Protocol (Feldman 1987-style, simplified):
 *   1. Dealer picks random degree-t polynomial P(x) with P(0) = s
 *   2. Dealer broadcasts commitments g^{P_0}, ..., g^{P_t} (in exponent)
 *   3. Each party i can verify: g^{P(i)} = Π_j (g^{P_j})^{i^j}
 *   4. For reconstruction, parties broadcast shares; commitments
 *      identify cheaters.
 *
 * Note: VSS typically operates in a group where DDH holds.
 * For purely information-theoretic VSS, see Ben-Or, Goldwasser,
 * Wigderson (1988) using bivariate polynomials.
 *
 * @param shares       Output shares
 * @param secret       Secret to share
 * @param num_parties  Number of parties
 * @param threshold    Degree t
 * @param prime        Field prime
 * @param seed         Random seed
 * @return true on success
 */
bool bgw_vss_share(mpc_share_t shares[],
                    const mpc_field_element_t *secret,
                    uint32_t num_parties,
                    uint32_t threshold,
                    const mpc_field_element_t *prime,
                    uint64_t seed);

/**
 * Verify shares from a VSS distribution.
 *
 * Checks the consistency of shares with the published commitments.
 * Can identify which parties (if any) received inconsistent shares.
 *
 * @param shares     Shares to verify
 * @param n_shares   Number of shares
 * @param threshold  Degree t
 * @param prime      Field prime
 * @return Number of invalid shares detected (0 = all valid)
 */
uint32_t bgw_vss_verify(const mpc_share_t shares[],
                         uint32_t n_shares,
                         uint32_t threshold,
                         const mpc_field_element_t *prime);

/* ================================================================
 * BGW Circuit Builder API
 * ================================================================ */

/**
 * Add a gate to the BGW circuit.
 *
 * @param proto  BGW protocol
 * @param type   Gate type
 * @param in_a   First input wire index
 * @param in_b   Second input wire index
 * @param out    Output wire index
 * @param const_val  Constant value (for C-add/C-mul)
 * @param owner  Owner ID (for INPUT gates)
 * @return true if gate added
 */
bool bgw_add_gate(bgw_protocol_t *proto,
                   bgw_gate_type_t type,
                   uint32_t in_a, uint32_t in_b, uint32_t out,
                   const mpc_field_element_t *const_val,
                   uint32_t owner);

/**
 * Execute all gates in the BGW circuit.
 *
 * Processes gates in topological order. Addition/subtraction/constant
 * gates are free (local). Multiplication gates trigger the degree
 * reduction protocol.
 *
 * @param proto  BGW protocol with filled gate list
 * @param seed   Random seed for multiplication gates
 * @return true if circuit evaluation succeeded
 */
bool bgw_evaluate_circuit(bgw_protocol_t *proto, uint64_t seed);

/**
 * Print BGW protocol state (debugging/education).
 *
 * @param proto  BGW protocol
 */
void bgw_print_state(const bgw_protocol_t *proto);

/* ================================================================
 * CCD Protocol: Honest Majority without Broadcast (t < n/3)
 * ================================================================ */

/**
 * CCD protocol state.
 *
 * CCD achieves information-theoretic MPC with t < n/3 using only
 * private channels (no broadcast assumption). The key technique is
 * "gradecast" — a graded broadcast primitive that achieves consensus
 * among honest parties despite the lower corruption threshold.
 *
 * THEOREM (CCD 1988): For t < n/3, there exists an information-
 * theoretically secure MPC protocol using only pairwise private
 * channels (no broadcast). This threshold is tight: if t ≥ n/3,
 * broadcast is necessary.
 */
typedef struct {
    mpc_instance_t  mpc;            /**< MPC configuration */
    mpc_share_t     shares[MPC_MAX_PARTIES][MPC_MAX_PARTIES];
                                    /**< Shares matrix for CCD */
    uint32_t        num_wires;      /**< Number of active wires */
    mpc_field_element_t wire_values[BGW_MAX_WIRES];  /**< Reconstructed values */
} ccd_protocol_t;

/**
 * Initialize a CCD protocol instance.
 *
 * Requires t < n/3 for information-theoretic security.
 *
 * @param proto  CCD protocol to initialize
 * @param inst   MPC instance (must satisfy t < n/3)
 * @return true on success
 */
bool ccd_init(ccd_protocol_t *proto, const mpc_instance_t *inst);

/**
 * Check if the CCD precondition holds: t < n/3.
 *
 * @param inst  MPC instance
 * @return true if t < n/3
 */
bool ccd_check_precondition(const mpc_instance_t *inst);

/**
 * Gradecast: a weaker form of broadcast achievable with t < n/3.
 *
 * Gradecast (Feldman & Micali 1988) is a 3-round protocol where:
 *   - Each party i sends message m_i to all others
 *   - Each party outputs (value, grade) where grade ∈ {0,1,2}
 *   - If sender is honest, all honest parties output (m_sender, 2)
 *   - If any honest party outputs (v, 2), all honest output (v, ≥1)
 *
 * This is weaker than broadcast (2 vs 1 grade differ) but sufficient
 * for MPC when combined with t < n/3.
 *
 * @param proto  CCD protocol
 * @param sender Sender party ID
 * @param msg    Message to gradecast
 * @param seed   Random seed
 * @return true if gradecast succeeded
 */
bool ccd_gradecast(ccd_protocol_t *proto,
                    uint32_t sender,
                    const mpc_field_element_t *msg,
                    uint64_t seed);

/* ================================================================
 * Honest Majority Theorems (L4)
 * ================================================================ */

/**
 * Verify the BGW completeness theorem for a specific circuit.
 *
 * THEOREM (BGW Completeness): For every n-party functionality f
 * computable by an arithmetic circuit over GF(p) and every t < n/2,
 * there exists a protocol that securely computes f with perfect
 * security against t semi-honest adversaries.
 *
 * This function checks all the necessary conditions for the theorem
 * to apply to a given protocol instance.
 *
 * @param proto  Initialized BGW protocol
 * @param n_gates Number of gates in the circuit
 * @return true if all BGW theorem conditions are met
 */
bool bgw_verify_completeness(const bgw_protocol_t *proto, uint32_t n_gates);

/**
 * Impossibility result for honest majority.
 *
 * THEOREM (Ben-Or, Goldwasser, Wigderson 1988; tight bound):
 *   - t ≥ n/2: Information-theoretic MPC with guaranteed output
 *     delivery is IMPOSSIBLE in the plain model (even with broadcast).
 *   - t ≥ n/3: Information-theoretic MPC without broadcast achieveable
 *     only for t < n/3 (CCD bound is tight).
 *
 * This function returns the tightest achievable security for given
 * (n, t) without additional setup assumptions.
 *
 * @param n  Number of parties
 * @param t  Threshold
 * @param out_majority  Output: majority type
 * @param out_output    Output: best achievable output delivery
 * @return true if some MPC is possible
 */
bool hm_mpc_feasibility_bound(uint32_t n, uint32_t t,
                               mpc_majority_type_t *out_majority,
                               mpc_output_type_t *out_output);

#endif /* HONEST_MAJORITY_H */
