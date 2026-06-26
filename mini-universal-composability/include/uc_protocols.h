/**
 * mini-universal-composability — UC Protocol Implementations
 *
 * Concrete protocol implementations that UC-securely realize various
 * ideal functionalities. Each protocol operates in a specified hybrid
 * model and comes with a proof of UC security (simulation-based).
 *
 * Protocols implemented:
 *   1. π_COM^CRS — UC-secure commitment in F_CRS-hybrid
 *      (Pedersen-style commitment, UC-secure via trapdoor equivocation)
 *   2. π_OT^CRS  — UC-secure oblivious transfer in F_CRS-hybrid
 *      (Naor-Pinkas / Peikert-Vaikuntanathan-Waters paradigm)
 *   3. π_ZK^CRS  — UC-secure NIZK in F_CRS-hybrid
 *      (Groth-Sahai proofs paradigm)
 *   4. π_COIN^BC — Coin-tossing in F_BC-hybrid
 *      (Blum coin-tossing / Cleve bound)
 *   5. π_MPC^OT  — Secure multi-party computation in F_OT-hybrid
 *      (GMW paradigm: boolean circuit evaluation)
 *   6. π_AUTH^PKI— Authenticated channels in F_CP-hybrid
 *      (Sigma protocol + key registration)
 *
 * Each protocol implements the real-world part of a UC security proof.
 * The proof shows: ∃ simulator S such that ∀ environment Z:
 *   |Pr[Z(EXEC[π, A, Z]) = 1] - Pr[Z(EXEC[F, S, Z]) = 1]| ≤ negl(λ)
 *
 * Reference: Canetti, J.ACM 2020; Lindell, "How to Simulate It", 2017.
 *
 * Knowledge coverage:
 *   L1: protocol definition, party behavior, message format
 *   L2: computational assumptions (DDH, DCR, LWE)
 *   L3: finite-field arithmetic, group operations
 *   L4: UC-security proofs via simulation
 *   L5: protocol design patterns (commit-and-prove, cut-and-choose)
 *   L6: commitment, OT, ZK, MPC as canonical UC problems
 *   L7: real-world protocol analysis (TLS, Signal, blockchain bridges)
 */

#ifndef UC_PROTOCOLS_H
#define UC_PROTOCOLS_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "uc_framework.h"
#include "uc_itm.h"
#include "uc_ideal.h"
#include "uc_simulator.h"

/* ────────────────────────────────────────────
 * L2: Computational Assumptions
 * ──────────────────────────────────────────── */

/**
 * Hardness assumption type
 *
 * UC protocols rely on computational assumptions.
 * The choice of assumption determines efficiency and setup requirements.
 */
typedef enum {
    UC_ASSUMPTION_NONE,        /**< Information-theoretic (no assumption) */
    UC_ASSUMPTION_DLOG,        /**< Discrete logarithm hardness */
    UC_ASSUMPTION_DDH,         /**< Decisional Diffie-Hellman */
    UC_ASSUMPTION_DCR,         /**< Decisional Composite Residuosity */
    UC_ASSUMPTION_LWE,         /**< Learning With Errors */
    UC_ASSUMPTION_OWF,         /**< One-way function existence */
    UC_ASSUMPTION_QR,          /**< Quadratic residuosity */
    UC_ASSUMPTION_FACTORING,   /**< Integer factorization */
    UC_ASSUMPTION_RSA,         /**< RSA assumption */
} UC_Assumption;

/* ────────────────────────────────────────────
 * L3: Group Parameters (for DLOG-based protocols)
 * ──────────────────────────────────────────── */

#define UC_GROUP_ORDER_BITS   256
#define UC_GROUP_ELEMENT_BYTES 32

/**
 * Cyclic group parameters
 *
 * Many UC protocols operate in a cyclic group G of prime order q
 * where the DDH assumption holds. The group is typically an elliptic
 * curve group (e.g., secp256k1, Curve25519) or a subgroup of Z_p^*.
 */
typedef struct {
    uint8_t  generator[UC_GROUP_ELEMENT_BYTES];   /**< Generator g ∈ G */
    uint8_t  order[UC_GROUP_ELEMENT_BYTES];        /**< Group order q */
    uint32_t element_bytes;                         /**< Size of group elements */
    bool     is_ec_group;                           /**< Whether elliptic curve */
} UC_GroupParams;

/* ────────────────────────────────────────────
 * L5: Commitment Protocol (F_CRS-hybrid)
 * ──────────────────────────────────────────── */

/**
 * Commitment protocol state
 *
 * Implements a UC-secure commitment scheme in the F_CRS-hybrid model.
 * Uses a Pedersen-style construction: given CRS = (g, h) where h = g^x,
 * a commitment to v is Com(v; r) = g^v · h^r.
 *
 * The simulator (who knows the trapdoor x = log_g(h)) can equivocate:
 *   Open Com(v; r) to v' by computing r' = (v - v' + x·r) / x.
 *
 * Protocol phases:
 *   1. Setup: F_CRS delivers (g, h) to both parties
 *   2. Commit: Sender computes c = Com(v; r), sends c to Receiver
 *   3. Open:   Sender sends (v, r); Receiver checks c = Com(v; r)
 */
typedef enum {
    UC_PROTOCOM_IDLE,          /**< Not started */
    UC_PROTOCOM_SETUP,         /**< Acquiring CRS */
    UC_PROTOCOM_COMMITTED,     /**< Commitment sent */
    UC_PROTOCOM_OPENED,        /**< Opening verified */
} UC_ProtoComState;

typedef struct {
    UC_ProtoComState state;                         /**< Current protocol state */
    UC_PartyID       sender;                        /**< Committer */
    UC_PartyID       receiver;                      /**< Receiver */
    uint8_t          crs_g[UC_GROUP_ELEMENT_BYTES]; /**< CRS element g */
    uint8_t          crs_h[UC_GROUP_ELEMENT_BYTES]; /**< CRS element h = g^x */
    uint8_t          commitment[UC_GROUP_ELEMENT_BYTES]; /**< Com(v; r) */
    uint8_t          value[UC_COM_MAX_VALUE_LEN];   /**< Committed value v */
    uint32_t         value_len;                      /**< Value length */
    uint8_t          randomness[UC_GROUP_ELEMENT_BYTES]; /**< Randomness r */
    uint8_t          trapdoor[UC_GROUP_ELEMENT_BYTES];   /**< log_g(h) for simulator */
    bool             has_trapdoor;                    /**< Simulator knows trapdoor */
    UC_SessionID     sid;                            /**< Session ID */
} UC_ProtocolCommitment;

/* ────────────────────────────────────────────
 * L5: OT Protocol (F_CRS-hybrid)
 * ──────────────────────────────────────────── */

/**
 * OT protocol state
 *
 * Implements UC-secure 1-out-of-2 OT in the F_CRS-hybrid model.
 * Construction: Naor-Pinkas paradigm using DDH.
 *
 * Given CRS = (g₀, g₁, h), where the simulator knows at least one
 * discrete log, the protocol provides:
 *   - Receiver privacy: Sender cannot distinguish σ
 *   - Sender privacy: Receiver cannot learn m_{1-σ}
 */
typedef enum {
    UC_PROTOOT_IDLE,           /**< Not started */
    UC_PROTOOT_SETUP,          /**< Acquiring CRS */
    UC_PROTOOT_RECEIVER_MSG,   /**< Receiver sent first message */
    UC_PROTOOT_SENDER_MSG,     /**< Sender sent ciphertexts */
    UC_PROTOOT_DONE,           /**< OT complete */
} UC_ProtoOTState;

typedef struct {
    UC_ProtoOTState  state;                          /**< Protocol state */
    UC_PartyID       sender;                         /**< Sender */
    UC_PartyID       receiver;                       /**< Receiver */
    uint8_t          choice;                         /**< Receiver's σ ∈ {0,1} */
    uint8_t          m0[UC_OT_MAX_MSG_LEN];          /**< Sender's message 0 */
    uint8_t          m1[UC_OT_MAX_MSG_LEN];          /**< Sender's message 1 */
    uint32_t         msg_len;                        /**< Message length */
    uint8_t          output[UC_OT_MAX_MSG_LEN];      /**< Receiver's output m_σ */
    /* Cryptographic intermediate values */
    uint8_t          pk0[UC_GROUP_ELEMENT_BYTES];    /**< Public key for m₀ */
    uint8_t          pk1[UC_GROUP_ELEMENT_BYTES];    /**< Public key for m₁ */
    uint8_t          sk[UC_GROUP_ELEMENT_BYTES];     /**< Receiver's secret key */
    bool             has_trapdoor;                    /**< Simulator knows trapdoor */
    UC_SessionID     sid;                             /**< Session ID */
} UC_ProtocolOT;

/* ────────────────────────────────────────────
 * L5: NIZK Protocol (F_CRS-hybrid)
 * ──────────────────────────────────────────── */

#define UC_PROTOZK_MAX_PROOF_LEN  512

/**
 * NIZK protocol state
 *
 * Implements a UC-secure Non-Interactive Zero-Knowledge proof in the
 * F_CRS-hybrid model. Uses the Groth-Sahai paradigm:
 * given a CRS that can be either binding or hiding, the prover creates
 * a proof π that R(x,w)=1. The simulator can create proofs for any
 * statement without knowing a witness (when CRS is hiding).
 */
typedef enum {
    UC_PROTOZK_IDLE,           /**< Not started */
    UC_PROTOZK_SETUP,          /**< Acquiring CRS */
    UC_PROTOZK_PROOF_SENT,     /**< Proof sent to verifier */
    UC_PROTOZK_VERIFIED,       /**< Verifier checked proof */
} UC_ProtoZKState;

typedef struct {
    UC_ProtoZKState  state;                          /**< Protocol state */
    UC_PartyID       prover;                         /**< Prover */
    UC_PartyID       verifier;                       /**< Verifier */
    uint8_t          statement[UC_ZK_MAX_STATEMENT_LEN]; /**< Statement x */
    uint32_t         statement_len;                   /**< Statement length */
    uint8_t          witness[UC_ZK_MAX_WITNESS_LEN]; /**< Witness w */
    uint32_t         witness_len;                     /**< Witness length */
    uint8_t          proof[UC_PROTOZK_MAX_PROOF_LEN]; /**< Generated proof */
    uint32_t         proof_len;                       /**< Proof length */
    bool             verified;                        /**< Verification result */
    bool             simulation_mode;                 /**< In simulation mode */
    UC_SessionID     sid;                             /**< Session ID */
} UC_ProtocolZK;

/* ────────────────────────────────────────────
 * L5: Coin-Tossing Protocol (F_BC-hybrid)
 * ──────────────────────────────────────────── */

/**
 * Coin-tossing protocol state
 *
 * UC-secure coin-tossing: each party commits to a random bit,
 * then reveals. The coin is the XOR of all bits.
 *
 * Cleve (STOC 1986) showed that fair coin-tossing is impossible
 * without honest majority in the plain model. In UC, it's realizable
 * in the F_Com-hybrid (or F_CRS-hybrid) model.
 *
 * Protocol:
 *   1. Each Pᵢ commits to rᵢ ← {0,1}
 *   2. All parties open commitments
 *   3. Coin = r₁ ⊕ r₂ ⊕ ... ⊕ rₙ
 */
typedef struct {
    uint8_t          committed_bits[UC_MAX_PARTIES];  /**< rᵢ per party */
    uint8_t          opened_bits[UC_MAX_PARTIES];      /**< Opened rᵢ per party */
    bool             committed[UC_MAX_PARTIES];         /**< Has Pᵢ committed? */
    bool             opened[UC_MAX_PARTIES];            /**< Has Pᵢ opened? */
    uint32_t         num_parties;                       /**< Total parties */
    uint8_t          coin_result;                       /**< Final XOR result */
    bool             complete;                          /**< Protocol complete? */
    UC_SessionID     sid;                               /**< Session ID */
} UC_ProtocolCoinToss;

/* ────────────────────────────────────────────
 * L5: GMW-style MPC Protocol (F_OT-hybrid)
 * ──────────────────────────────────────────── */

#define UC_MPC_MAX_GATES       256
#define UC_MPC_MAX_WIRES       512
#define UC_MPC_SHARE_BYTES     16

/**
 * Boolean gate type for circuit evaluation
 */
typedef enum {
    UC_GATE_AND,              /**< AND gate (×) */
    UC_GATE_XOR,              /**< XOR gate (⊕) — free in GMW */
    UC_GATE_NOT,              /**< NOT gate (¬) */
    UC_GATE_INPUT,            /**< Input wire (no gate) */
    UC_GATE_OUTPUT,           /**< Output wire (reveal) */
} UC_GateType;

/**
 * Boolean circuit gate
 */
typedef struct {
    UC_GateType  type;          /**< Gate type */
    uint32_t     input_a;       /**< First input wire index */
    uint32_t     input_b;       /**< Second input wire index */
    uint32_t     output;        /**< Output wire index */
} UC_Gate;

/**
 * Boolean circuit representation
 */
typedef struct {
    UC_Gate      gates[UC_MPC_MAX_GATES];     /**< Gate list */
    uint32_t     num_gates;                    /**< Number of gates */
    uint32_t     num_wires;                    /**< Number of wires */
    uint32_t     input_wires[UC_MAX_PARTIES][16]; /**< Input wires per party */
    uint32_t     input_counts[UC_MAX_PARTIES]; /**< Number of inputs per party */
    uint32_t     output_wires[UC_MAX_PARTIES][8]; /**< Output wires per party */
    uint32_t     output_counts[UC_MAX_PARTIES]; /**< Number of outputs per party */
    uint32_t     num_parties;                  /**< Number of parties */
} UC_BooleanCircuit;

/**
 * GMW protocol state
 *
 * The Goldreich-Micali-Wigderson (GMW) protocol evaluates a boolean
 * circuit using secret-shared values. XOR gates are computed locally;
 * AND gates use 1-out-of-4 OT in the 2-party case or Beaver triples
 * in the multi-party case.
 *
 * Operating in F_OT-hybrid model, GMW UC-securely realizes F_MPC
 * for any polynomial-sized boolean circuit.
 */
typedef struct {
    UC_BooleanCircuit circuit;                       /**< Circuit to evaluate */
    uint8_t           shares[UC_MPC_MAX_WIRES][UC_MPC_SHARE_BYTES]; /**< Wire shares */
    bool              wire_ready[UC_MPC_MAX_WIRES]; /**< Wire values computed */
    uint32_t          current_gate;                  /**< Gate being processed */
    bool              evaluation_complete;            /**< All gates evaluated */
    UC_SessionID      sid;                           /**< Session ID */
} UC_ProtocolMPC;

/* ────────────────────────────────────────────
 * L5: Authenticated Channel Protocol (F_CP-hybrid)
 * ──────────────────────────────────────────── */

#define UC_AUTH_KEY_BYTES    32
#define UC_AUTH_TAG_BYTES    16

/**
 * Authenticated channel protocol
 *
 * In the F_CP-hybrid model (certified public keys), realizes F_SMT
 * using symmetric-key authentication (MAC). Parties exchange public
 * keys via F_CP, then use them to set up a shared symmetric key
 * (via Diffie-Hellman), and authenticate messages with HMAC.
 */
typedef struct {
    UC_PartyID       sender;                      /**< Sender */
    UC_PartyID       receiver;                    /**< Receiver */
    uint8_t          sender_pk[UC_CP_MAX_KEY_LEN]; /**< Sender's public key */
    uint8_t          receiver_pk[UC_CP_MAX_KEY_LEN]; /**< Receiver's public key */
    uint8_t          shared_key[UC_AUTH_KEY_BYTES]; /**< Derived shared key */
    bool             key_established;               /**< Key exchange done */
    uint32_t         messages_sent;                 /**< Counter */
    UC_SessionID     sid;                          /**< Session ID */
} UC_ProtocolAuthChannel;

/* ────────────────────────────────────────────
 * L6: Aggregate Protocol Statistics
 * ──────────────────────────────────────────── */

/**
 * Protocol execution report
 *
 * After running a protocol, collect statistics for security analysis.
 */
typedef struct {
    UC_IdealType     functionality;       /**< Target ideal functionality */
    UC_Assumption    assumption;          /**< Computational assumption */
    uint32_t         rounds_executed;     /**< Protocol rounds */
    uint64_t         bits_communicated;    /**< Total communication */
    double           sim_advantage;       /**< Simulator's distinguishing advantage */
    bool             uc_secure;           /**< Final security verdict */
    const char      *proof_reference;     /**< Bibliographic reference */
} UC_ProtocolReport;

/* ────────────────────────────────────────────
 * Function Declarations
 * ──────────────────────────────────────────── */

/* Group parameter helpers */
void uc_group_init(UC_GroupParams *gp, bool is_ec);
void uc_group_multiply(const UC_GroupParams *gp,
                       const uint8_t *a, const uint8_t *b,
                       uint8_t *result);
void uc_group_exponentiate(const UC_GroupParams *gp,
                            const uint8_t *base, const uint8_t *exp,
                            uint8_t *result);
void uc_group_random_element(const UC_GroupParams *gp, uint64_t seed,
                              uint8_t *result);

/* UC Commitment Protocol */
void uc_proto_com_init(UC_ProtocolCommitment *com, UC_PartyID sender,
                       UC_PartyID receiver, UC_SessionID sid);
bool uc_proto_com_setup(UC_ProtocolCommitment *com,
                        const uint8_t *crs_g, const uint8_t *crs_h,
                        const uint8_t *trapdoor);
bool uc_proto_com_commit(UC_ProtocolCommitment *com,
                         const uint8_t *value, uint32_t len);
bool uc_proto_com_open(UC_ProtocolCommitment *com,
                       uint8_t *value_out, uint32_t *len_out);
bool uc_proto_com_verify(const UC_ProtocolCommitment *com);
bool uc_proto_com_equivocate(UC_ProtocolCommitment *com,
                              const uint8_t *new_value, uint32_t new_len);

/* UC OT Protocol */
void uc_proto_ot_init(UC_ProtocolOT *ot, UC_PartyID sender,
                      UC_PartyID receiver, UC_SessionID sid);
bool uc_proto_ot_setup(UC_ProtocolOT *ot, const uint8_t *trapdoor);
bool uc_proto_ot_receiver_message(UC_ProtocolOT *ot, uint8_t choice,
                                   uint8_t *msg_out, uint32_t *msg_len);
bool uc_proto_ot_sender_message(UC_ProtocolOT *ot,
                                 const uint8_t *m0, const uint8_t *m1,
                                 uint32_t len,
                                 const uint8_t *receiver_msg, uint32_t rmsg_len,
                                 uint8_t *ct0, uint8_t *ct1, uint32_t *ct_len);
bool uc_proto_ot_decrypt(UC_ProtocolOT *ot,
                          const uint8_t *ct, uint32_t ct_len,
                          uint8_t *output);

/* UC NIZK Protocol */
void uc_proto_zk_init(UC_ProtocolZK *zk, UC_PartyID prover,
                      UC_PartyID verifier, UC_SessionID sid);
bool uc_proto_zk_setup(UC_ProtocolZK *zk, bool simulation_mode);
bool uc_proto_zk_prove(UC_ProtocolZK *zk,
                       const uint8_t *stmt, uint32_t stmt_len,
                       const uint8_t *wit, uint32_t wit_len,
                       bool (*verify_relation)(const uint8_t *, uint32_t,
                                                const uint8_t *, uint32_t));
bool uc_proto_zk_verify(UC_ProtocolZK *zk);
bool uc_proto_zk_simulate(UC_ProtocolZK *zk,
                           const uint8_t *stmt, uint32_t stmt_len);

/* UC Coin-Tossing Protocol */
void uc_proto_coin_init(UC_ProtocolCoinToss *coin, uint32_t num_parties,
                        UC_SessionID sid);
bool uc_proto_coin_commit(UC_ProtocolCoinToss *coin, uint32_t party_idx,
                          uint8_t bit);
bool uc_proto_coin_open(UC_ProtocolCoinToss *coin, uint32_t party_idx,
                         uint8_t bit);
uint8_t uc_proto_coin_result(const UC_ProtocolCoinToss *coin);
bool uc_proto_coin_is_complete(const UC_ProtocolCoinToss *coin);

/* UC GMW MPC Protocol */
void uc_proto_mpc_init(UC_ProtocolMPC *mpc, UC_SessionID sid);
bool uc_proto_mpc_load_circuit(UC_ProtocolMPC *mpc, const UC_BooleanCircuit *circuit);
bool uc_proto_mpc_set_input(UC_ProtocolMPC *mpc, uint32_t party_idx,
                            uint32_t wire_idx, const uint8_t *share);
bool uc_proto_mpc_evaluate(UC_ProtocolMPC *mpc);
bool uc_proto_mpc_get_output(const UC_ProtocolMPC *mpc, uint32_t wire_idx,
                             uint8_t *output);

/* Boolean circuit helpers */
void uc_circuit_init(UC_BooleanCircuit *circ, uint32_t num_parties);
bool uc_circuit_add_input(UC_BooleanCircuit *circ, uint32_t party_idx,
                          uint32_t wire_idx);
bool uc_circuit_add_output(UC_BooleanCircuit *circ, uint32_t party_idx,
                           uint32_t wire_idx);
bool uc_circuit_add_gate(UC_BooleanCircuit *circ, UC_GateType type,
                         uint32_t in_a, uint32_t in_b, uint32_t out);
bool uc_circuit_add_and(UC_BooleanCircuit *circ, uint32_t a, uint32_t b,
                        uint32_t out);
bool uc_circuit_add_xor(UC_BooleanCircuit *circ, uint32_t a, uint32_t b,
                        uint32_t out);
bool uc_circuit_add_not(UC_BooleanCircuit *circ, uint32_t a, uint32_t out);

/* Authenticated Channel Protocol */
void uc_proto_auth_init(UC_ProtocolAuthChannel *auth, UC_PartyID sender,
                        UC_PartyID receiver, UC_SessionID sid);
bool uc_proto_auth_key_exchange(UC_ProtocolAuthChannel *auth,
                                 const uint8_t *sender_sk, const uint8_t *receiver_pk);
bool uc_proto_auth_send(UC_ProtocolAuthChannel *auth,
                         const uint8_t *msg, uint32_t len,
                         uint8_t *auth_msg, uint32_t *auth_len);
bool uc_proto_auth_receive(UC_ProtocolAuthChannel *auth,
                            const uint8_t *auth_msg, uint32_t auth_len,
                            uint8_t *msg, uint32_t *len);

/* Protocol Report Helper */
void uc_proto_report_init(UC_ProtocolReport *report, UC_IdealType func,
                          UC_Assumption assumption, const char *reference);
void uc_proto_report_finalize(UC_ProtocolReport *report, uint32_t rounds,
                              uint64_t comm_bits, double sim_adv);

/* Test vectors for known assumptions */
bool uc_assumption_ddh_test(const UC_GroupParams *gp,
                             const uint8_t *g, const uint8_t *a,
                             const uint8_t *b, const uint8_t *c);
bool uc_assumption_owf_test(const uint8_t *x, const uint8_t *y, uint32_t len,
                             void (*f)(const uint8_t *, uint8_t *, uint32_t));

#endif /* UC_PROTOCOLS_H */