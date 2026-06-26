/**
 * mini-universal-composability — Ideal Functionalities
 *
 * In the UC framework, the ideal world is defined by an ideal functionality
 * F that captures the security requirements of a cryptographic task.
 * F acts as a trusted third party: it receives inputs from parties,
 * performs the computation, and returns outputs. The adversary in the
 * ideal world (called the simulator S) interacts with F in limited ways
 * (e.g., learning message lengths, delaying delivery).
 *
 * We implement several core ideal functionalities:
 *   F_CRS  — Common Reference String (setup)
 *   F_OT   — Oblivious Transfer
 *   F_Com  — Commitment
 *   F_ZK   — Zero-Knowledge proof of statement
 *   F_BC   — Broadcast channel
 *   F_CP   — Certified Public-Key delivery
 *   F_SMT  — Secure Message Transmission
 *
 * Reference: Canetti, "Universally Composable Security", J.ACM 2020, §4-5.
 *
 * Knowledge coverage:
 *   L1: ideal functionality definition, F-hybrid model
 *   L2: polynomial-time ideal computation
 *   L3: formal specification of F as a state machine
 *   L4: equivalence: real protocol UC-emulates ideal functionality
 *   L5: realization of ideal functionalities by protocols
 *   L6: F_OT, F_Com, F_ZK, F_CRS are foundational building blocks
 */

#ifndef UC_IDEAL_H
#define UC_IDEAL_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "uc_framework.h"
#include "uc_itm.h"

/* ────────────────────────────────────────────
 * L1: Ideal Functionality Base Type
 * ──────────────────────────────────────────── */

/**
 * Type identifier for ideal functionalities
 */
typedef enum {
    UC_IDEAL_CRS,         /**< Common Reference String */
    UC_IDEAL_OT,          /**< Oblivious Transfer (1-out-of-2) */
    UC_IDEAL_COM,         /**< Commitment */
    UC_IDEAL_ZK,          /**< Zero-Knowledge proof */
    UC_IDEAL_BC,          /**< Broadcast */
    UC_IDEAL_CP,          /**< Certified Public-Key delivery */
    UC_IDEAL_SMT,         /**< Secure Message Transmission */
    UC_IDEAL_MPC,         /**< General MPC */
    UC_IDEAL_COIN,        /**< Coin-tossing */
} UC_IdealType;

/* ────────────────────────────────────────────
 * F_CRS: Common Reference String
 * ──────────────────────────────────────────── */

#define UC_CRS_MAX_LENGTH  512

/**
 * F_CRS — Common Reference String functionality
 *
 * Upon invocation, F_CRS samples a string crs ← D (from some distribution D)
 * and sends it to all parties and the adversary. This models the CRS setup
 * assumption. In UC, the CRS model is a standard setup assumption that
 * enables UC-secure commitment and ZK.
 *
 * Protocol π^{F_CRS} operates in the F_CRS-hybrid model.
 */
typedef struct {
    uint8_t  crs_value[UC_CRS_MAX_LENGTH];  /**< The CRS string */
    uint32_t crs_len;                        /**< Length of the CRS */
    bool     generated;                      /**< Whether CRS has been generated */
    bool     delivered[UC_MAX_PARTIES];      /**< Per-party delivery status */
    uint32_t num_parties;                    /**< Number of registered parties */
    UC_SessionID sid;                        /**< Session identifier */
} UC_IdealCRS;

/* ────────────────────────────────────────────
 * F_OT: Oblivious Transfer
 * ──────────────────────────────────────────── */

#define UC_OT_MAX_MSG_LEN  256

/**
 * F_OT — 1-out-of-2 Oblivious Transfer
 *
 * Input:  Sender inputs (m₀, m₁); Receiver inputs σ ∈ {0,1}
 * Output: Receiver gets m_σ; Sender learns nothing
 *
 * F_OT guarantees: receiver privacy (sender doesn't learn σ) and
 * sender privacy (receiver doesn't learn m_{1-σ}).
 *
 * In UC, F_OT is a fundamental primitive from which general secure
 * computation can be built (via GMW-style circuit evaluation).
 */
typedef struct {
    uint8_t  m0[UC_OT_MAX_MSG_LEN];     /**< Sender's message 0 */
    uint8_t  m1[UC_OT_MAX_MSG_LEN];     /**< Sender's message 1 */
    uint32_t msg_len;                   /**< Length of each message */
    uint8_t  choice;                    /**< Receiver's choice σ ∈ {0,1} */
    bool     sender_input_ready;        /**< Has sender submitted input? */
    bool     receiver_input_ready;      /**< Has receiver submitted choice? */
    bool     output_delivered;          /**< Has output been delivered? */
    UC_PartyID sender_pid;              /**< Sender identity */
    UC_PartyID receiver_pid;            /**< Receiver identity */
    UC_SessionID sid;                   /**< Session identifier */
} UC_IdealOT;

/* ────────────────────────────────────────────
 * F_Com: Commitment
 * ──────────────────────────────────────────── */

#define UC_COM_MAX_VALUE_LEN  256

/**
 * F_Com — Commitment functionality
 *
 * Phase 1 (Commit):  Sender inputs value v; F stores (sender, v)
 * Phase 2 (Open):    Sender sends "open"; F sends v to receiver
 *
 * Security guarantees:
 *   Hiding:   Receiver learns nothing about v before open
 *   Binding:  Sender cannot change v after commit
 *
 * F_Com is realizable in the F_CRS-hybrid model using Pedersen commitments
 * or Naor-style commitments from one-way functions.
 */
typedef enum {
    UC_COM_IDLE,          /**< Waiting for commit */
    UC_COM_COMMITTED,     /**< Value committed, not yet opened */
    UC_COM_OPENED,        /**< Value opened */
} UC_ComPhase;

typedef struct {
    uint8_t     value[UC_COM_MAX_VALUE_LEN];  /**< Committed value */
    uint32_t    value_len;                     /**< Length of committed value */
    UC_ComPhase phase;                         /**< Current phase */
    bool        sender_input_ready;            /**< Has sender submitted? */
    bool        receiver_ack;                  /**< Has receiver acknowledged? */
    UC_PartyID  sender_pid;                    /**< Committer identity */
    UC_PartyID  receiver_pid;                  /**< Receiver identity */
    UC_SessionID sid;                          /**< Session identifier */
} UC_IdealCommitment;

/* ────────────────────────────────────────────
 * F_ZK: Zero-Knowledge Proof
 * ──────────────────────────────────────────── */

#define UC_ZK_MAX_STATEMENT_LEN  512
#define UC_ZK_MAX_WITNESS_LEN    256

/**
 * F_ZK — Zero-Knowledge functionality
 *
 * Input:  Prover inputs (x, w) where x is a statement and w is a witness
 *         such that R(x, w) = true for relation R.
 * Output: Verifier receives accept/reject depending on R(x, w).
 *
 * Security:
 *   Completeness:  If R(x,w)=true, verifier accepts
 *   Soundness:     If ∀w: R(x,w)=false, verifier rejects (except negl)
 *   Zero-Knowledge: Verifier learns nothing beyond R(x,w) ∈ {true, false}
 *
 * In UC, F_ZK for NP relations is realizable in the F_CRS-hybrid model
 * using NIZK proof systems or Ω-protocols compiled with F_CRS.
 */
typedef struct {
    uint8_t     statement[UC_ZK_MAX_STATEMENT_LEN];  /**< Statement x */
    uint32_t    statement_len;                        /**< Statement length */
    uint8_t     witness[UC_ZK_MAX_WITNESS_LEN];       /**< Witness w */
    uint32_t    witness_len;                          /**< Witness length */
    bool        relation_result;                      /**< R(x,w) evaluation */
    bool        prover_input_ready;                   /**< Has prover submitted? */
    bool        output_delivered;                     /**< Has output been delivered? */
    UC_PartyID  prover_pid;                           /**< Prover identity */
    UC_PartyID  verifier_pid;                         /**< Verifier identity */
    UC_SessionID sid;                                 /**< Session identifier */
} UC_IdealZK;

/* ────────────────────────────────────────────
 * F_BC: Broadcast
 * ──────────────────────────────────────────── */

#define UC_BC_MAX_MSG_LEN  512

/**
 * F_BC — Broadcast channel
 *
 * A sender inputs a message m; F_BC delivers m to all registered parties.
 * This captures the guarantee that all honest parties see the same message.
 * In the standard UC model, broadcast is not realizable without setup
 * assumptions (except with honest majority).
 */
typedef struct {
    uint8_t     message[UC_BC_MAX_MSG_LEN];       /**< Broadcast message */
    uint32_t    msg_len;                            /**< Message length */
    bool        sender_input_ready;                 /**< Has sender input? */
    bool        delivered[UC_MAX_PARTIES];          /**< Delivery status per party */
    uint32_t    num_parties;                        /**< Number of parties */
    UC_PartyID  sender_pid;                         /**< Sender */
    UC_SessionID sid;                               /**< Session */
} UC_IdealBroadcast;

/* ────────────────────────────────────────────
 * F_SMT: Secure Message Transmission
 * ──────────────────────────────────────────── */

#define UC_SMT_MAX_MSG_LEN  1024

/**
 * F_SMT — Secure Message Transmission
 *
 * A sender sends a message m to a designated receiver. F_SMT guarantees
 * that the adversary learns nothing about m (secrecy) and that m is
 * delivered faithfully (authenticity).
 *
 * Realized via symmetric encryption + MAC in the registered-key model,
 * or via public-key encryption in the F_CP-hybrid model.
 */
typedef struct {
    uint8_t     message[UC_SMT_MAX_MSG_LEN];    /**< Secret message */
    uint32_t    msg_len;                          /**< Message length */
    bool        delivered;                        /**< Delivered to receiver? */
    UC_PartyID  sender_pid;                       /**< Sender */
    UC_PartyID  receiver_pid;                     /**< Receiver */
    UC_SessionID sid;                             /**< Session */
} UC_IdealSMT;

/* ────────────────────────────────────────────
 * F_CP: Certified Public Key delivery
 * ──────────────────────────────────────────── */

#define UC_CP_MAX_KEY_LEN  256

/**
 * F_CP — Certified Public-Key delivery
 *
 * A party registers a public key; F_CP certifies it. Other parties can
 * retrieve certified public keys. Models a PKI.
 */
typedef struct {
    uint8_t     public_key[UC_CP_MAX_KEY_LEN];   /**< Public key */
    uint32_t    key_len;                           /**< Key length */
    UC_PartyID  owner;                            /**< Key owner */
    bool        certified;                         /**< Is key certified? */
    UC_SessionID sid;                              /**< Session */
} UC_IdealCertifiedKey;

/* ────────────────────────────────────────────
 * F_COIN: Coin-tossing
 * ──────────────────────────────────────────── */

#define UC_COIN_MAX_PARTIES  32

/**
 * F_COIN — Common coin-tossing
 *
 * Upon invocation by all parties, F_COIN samples a uniformly random bit
 * and delivers it to all parties. Used as a building block for
 * randomized protocols.
 */
typedef struct {
    uint8_t     coin_value;                        /**< Tossed coin bit */
    bool        generated;                          /**< Has coin been tossed? */
    bool        parties_ready[UC_COIN_MAX_PARTIES]; /**< Which parties invoked */
    uint32_t    num_parties;                        /**< Total parties */
    UC_SessionID sid;                               /**< Session */
} UC_IdealCoin;

/* ────────────────────────────────────────────
 * F_MPC: General Secure Multi-Party Computation
 * ──────────────────────────────────────────── */

#define UC_MPC_MAX_INPUT_LEN  512
#define UC_MPC_MAX_OUTPUT_LEN 512

/**
 * F_MPC — General n-party secure computation
 *
 * Each party Pᵢ inputs xᵢ. F_MPC computes f(x₁,...,xₙ) = (y₁,...,yₙ)
 * and delivers yᵢ to Pᵢ. This is the most general ideal functionality:
 * any well-formed functionality can be expressed as an instance of F_MPC.
 *
 * The UC theorem states: if there exists a protocol π that UC-securely
 * realizes F_OT (or F_Com), then there exists a protocol that UC-securely
 * realizes F_MPC for any polynomial-time computable function f.
 */
typedef struct {
    uint8_t     inputs[UC_MAX_PARTIES][UC_MPC_MAX_INPUT_LEN];   /**< Per-party inputs */
    uint32_t    input_len[UC_MAX_PARTIES];                       /**< Input lengths */
    uint8_t     outputs[UC_MAX_PARTIES][UC_MPC_MAX_OUTPUT_LEN]; /**< Per-party outputs */
    uint32_t    output_len[UC_MAX_PARTIES];                      /**< Output lengths */
    bool        input_ready[UC_MAX_PARTIES];                     /**< Input submission status */
    bool        output_delivered[UC_MAX_PARTIES];                /**< Output delivery status */
    uint32_t    num_parties;                                     /**< Number of parties */
    void       (*function)(const uint8_t **inputs, const uint32_t *input_lens,
                           uint8_t **outputs, uint32_t *output_lens,
                           uint32_t n);                           /**< Function to compute */
    UC_SessionID sid;                                             /**< Session */
} UC_IdealMPC;

/* ────────────────────────────────────────────
 * Universal Ideal Functionality Wrapper
 * ──────────────────────────────────────────── */

/**
 * Generic ideal functionality wrapper
 *
 * For flexible handling of different ideal functionalities in the
 * composition theorem framework.
 */
typedef struct {
    UC_IdealType  type;          /**< Type of ideal functionality */
    union {
        UC_IdealCRS         crs;
        UC_IdealOT          ot;
        UC_IdealCommitment  com;
        UC_IdealZK          zk;
        UC_IdealBroadcast   bc;
        UC_IdealSMT         smt;
        UC_IdealCertifiedKey cp;
        UC_IdealCoin        coin;
        UC_IdealMPC         mpc;
    } func;                      /**< Functionality-specific data */
    UC_SessionID     sid;       /**< Session identifier */
    bool             invoked;   /**< Whether F has been invoked */
    UC_ExecutionStats stats;   /**< Execution statistics */
} UC_IdealFunctionality;

/* ────────────────────────────────────────────
 * Function Declarations
 * ──────────────────────────────────────────── */

/**
 * Initialize an ideal functionality of a given type.
 *
 * @param f     Functionality to initialize.
 * @param type  Type of ideal functionality.
 * @param sid   Session identifier.
 */
void uc_ideal_init(UC_IdealFunctionality *f, UC_IdealType type, UC_SessionID sid);

/**
 * Reset an ideal functionality to its initial state.
 *
 * @param f  Functionality to reset.
 */
void uc_ideal_reset(UC_IdealFunctionality *f);

/* F_CRS operations */
void uc_crs_init(UC_IdealCRS *crs, UC_SessionID sid);
void uc_crs_generate(UC_IdealCRS *crs, uint64_t seed);
bool uc_crs_get(UC_IdealCRS *crs, uint8_t *out, uint32_t *len);
bool uc_crs_is_delivered(const UC_IdealCRS *crs, uint32_t party_index);
void uc_crs_mark_delivered(UC_IdealCRS *crs, uint32_t party_index);
void uc_crs_register_party(UC_IdealCRS *crs);
uint32_t uc_crs_party_count(const UC_IdealCRS *crs);

/* F_OT operations */
void uc_ot_init(UC_IdealOT *ot, UC_PartyID sender, UC_PartyID receiver, UC_SessionID sid);
bool uc_ot_sender_input(UC_IdealOT *ot, const uint8_t *m0, const uint8_t *m1, uint32_t len);
bool uc_ot_receiver_input(UC_IdealOT *ot, uint8_t choice);
bool uc_ot_deliver(UC_IdealOT *ot, uint8_t *output);
bool uc_ot_is_complete(const UC_IdealOT *ot);

/* F_Com operations */
void uc_com_init(UC_IdealCommitment *com, UC_PartyID sender, UC_PartyID receiver, UC_SessionID sid);
bool uc_com_commit(UC_IdealCommitment *com, const uint8_t *value, uint32_t len);
bool uc_com_open(UC_IdealCommitment *com, uint8_t *value_out, uint32_t *len_out);
bool uc_com_is_committed(const UC_IdealCommitment *com);
UC_ComPhase uc_com_get_phase(const UC_IdealCommitment *com);

/* F_ZK operations */
void uc_zk_init(UC_IdealZK *zk, UC_PartyID prover, UC_PartyID verifier, UC_SessionID sid);
bool uc_zk_prove(UC_IdealZK *zk, const uint8_t *statement, uint32_t stmt_len,
                 const uint8_t *witness, uint32_t wit_len,
                 bool (*relation)(const uint8_t *, uint32_t, const uint8_t *, uint32_t));
bool uc_zk_get_result(const UC_IdealZK *zk, bool *result);

/* F_BC operations */
void uc_bc_init(UC_IdealBroadcast *bc, UC_PartyID sender, uint32_t num_parties, UC_SessionID sid);
bool uc_bc_send(UC_IdealBroadcast *bc, const uint8_t *msg, uint32_t len);
bool uc_bc_deliver_to(UC_IdealBroadcast *bc, uint32_t party_index, uint8_t *msg, uint32_t *len);
bool uc_bc_all_delivered(const UC_IdealBroadcast *bc);

/* F_SMT operations */
void uc_smt_init(UC_IdealSMT *smt, UC_PartyID sender, UC_PartyID receiver, UC_SessionID sid);
bool uc_smt_send(UC_IdealSMT *smt, const uint8_t *msg, uint32_t len);
bool uc_smt_receive(UC_IdealSMT *smt, uint8_t *msg, uint32_t *len);

/* F_CP operations */
void uc_cp_init(UC_IdealCertifiedKey *cp, UC_PartyID owner, UC_SessionID sid);
bool uc_cp_register(UC_IdealCertifiedKey *cp, const uint8_t *pk, uint32_t len);
bool uc_cp_retrieve(const UC_IdealCertifiedKey *cp, uint8_t *pk, uint32_t *len);

/* F_COIN operations */
void uc_coin_init(UC_IdealCoin *coin, uint32_t num_parties, UC_SessionID sid);
bool uc_coin_invoke(UC_IdealCoin *coin, uint32_t party_index);
bool uc_coin_get(UC_IdealCoin *coin, uint8_t *value);

/* F_MPC operations */
void uc_mpc_init(UC_IdealMPC *mpc, uint32_t num_parties, UC_SessionID sid,
                 void (*func)(const uint8_t **, const uint32_t *,
                              uint8_t **, uint32_t *, uint32_t));
bool uc_mpc_submit_input(UC_IdealMPC *mpc, uint32_t party_index,
                         const uint8_t *input, uint32_t len);
bool uc_mpc_compute(UC_IdealMPC *mpc);
bool uc_mpc_get_output(const UC_IdealMPC *mpc, uint32_t party_index,
                       uint8_t *output, uint32_t *len);
bool uc_mpc_all_ready(const UC_IdealMPC *mpc);
bool uc_mpc_all_delivered(const UC_IdealMPC *mpc);

/**
 * Execute an ideal functionality activation.
 * Called when a party sends a message to the ideal functionality.
 *
 * @param f    Ideal functionality.
 * @param msg  Incoming message.
 * @param resp Output response message (allocated by caller).
 * @return true if F produced a response.
 */
bool uc_ideal_activate(UC_IdealFunctionality *f, const UC_Message *msg,
                       UC_Message *resp);

/**
 * Check if the ideal functionality has completed its task.
 *
 * @param f  Ideal functionality.
 * @return true if complete.
 */
bool uc_ideal_is_complete(const UC_IdealFunctionality *f);

/**
 * Get the type of an ideal functionality.
 *
 * @param f  Ideal functionality.
 * @return Type identifier.
 */
UC_IdealType uc_ideal_get_type(const UC_IdealFunctionality *f);

/**
 * Print a human-readable representation of the ideal functionality state.
 *
 * @param f  Ideal functionality.
 */
void uc_ideal_debug_print(const UC_IdealFunctionality *f);

#endif /* UC_IDEAL_H */