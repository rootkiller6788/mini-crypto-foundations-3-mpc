/**
 * mini-universal-composability — UC Framework Core
 *
 * Implements the Universal Composability (UC) framework as defined by
 * Ran Canetti (FOCS 2001 / J.ACM 2020). Every cryptographic protocol
 * analyzed via UC-emulation: π UC-emulates φ iff for every PPT adversary A
 * there exists a PPT simulator S such that no PPT environment Z can
 * distinguish EXEC[π,A,Z] from EXEC[φ,S,Z] with non-negligible advantage.
 *
 * Reference: Canetti, R. "Universally Composable Security: A New Paradigm
 * for Cryptographic Protocols." J. ACM 67(5), 2020.
 *
 * Course mapping: Princeton COS 551, ETH 263-4650, Stanford CS355
 *
 * Knowledge coverage:
 *   L1: ITM, environment Z, adversary A, protocol π, ideal functionality F
 *   L2: polynomial-time bounds, indistinguishability, hybrid model
 *   L3: state-machine-based ITM, message queue, activation schedule
 *   L4: UC composition theorem (universal composition with joint state)
 *   L5: simulator construction, dummy adversary reduction
 *   L6: commitment, coin-tossing, oblivious transfer in UC
 *   L7: TLS analysis, blockchain protocol composition
 *   L8: generalized UC (GUC), adaptive corruption, global setup
 *   L9: post-quantum UC, concurrent general composition
 */

#ifndef UC_FRAMEWORK_H
#define UC_FRAMEWORK_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <math.h>
#include <time.h>

/* ────────────────────────────────────────────
 * L1: Core Definitions
 * ──────────────────────────────────────────── */

/** Maximum number of parties in a UC execution */
#define UC_MAX_PARTIES           64

/** Maximum message payload size in bytes */
#define UC_MAX_MESSAGE_SIZE      4096

/** Maximum length of a session identifier */
#define UC_SESSION_ID_LEN        32

/** Security parameter (λ), typically 128 for computational security */
#define UC_SECURITY_PARAM        128

/** Statistical security parameter */
#define UC_STAT_SECURITY_PARAM   40

/** Maximum number of protocol rounds before timeout */
#define UC_MAX_ROUNDS            64

/** Maximum number of sub-sessions in a composition */
#define UC_MAX_SUB_SESSIONS      16

/** Maximum number of corruptions */
#define UC_MAX_CORRUPTIONS       32

/* ────────────────────────────────────────────
 * L1: Identity & Session Types
 * ──────────────────────────────────────────── */

/**
 * Party Identifier (PID)
 *
 * Each ITM instance has a unique identity within a protocol session.
 * PIDs are assigned by the environment at setup time.
 */
typedef struct {
    uint8_t  id[32];        /**< Unique party identifier */
    uint32_t index;          /**< Numeric index 0..UC_MAX_PARTIES-1 */
} UC_PartyID;

/**
 * Session Identifier (SID)
 *
 * Identifies a protocol execution instance. Multiple protocol sessions
 * can run concurrently; SIDs distinguish them. In UC, the SID is public
 * and known to all parties, the adversary, and the environment.
 */
typedef struct {
    uint8_t  data[UC_SESSION_ID_LEN];  /**< Session identifier bytes */
    uint32_t seq_num;                   /**< Sequence number for sub-sessions */
} UC_SessionID;

/**
 * Message type classification
 *
 * UC messages carry semantic type information for protocol state machines.
 */
typedef enum {
    UC_MSG_INPUT,           /**< Input from environment to party */
    UC_MSG_OUTPUT,          /**< Output from party to environment */
    UC_MSG_PROTOCOL,        /**< Protocol message between parties */
    UC_MSG_CORRUPT,         /**< Corruption request */
    UC_MSG_CORRUPT_REPLY,   /**< Corruption confirmation */
    UC_MSG_ADVERSARY,       /**< Communication with adversary */
    UC_MSG_SETUP,           /**< Setup phase message */
    UC_MSG_HALT,            /**< Halt/terminate directive */
    UC_MSG_IDEAL_SEND,      /**< Send to ideal functionality */
    UC_MSG_IDEAL_RECV,      /**< Receive from ideal functionality */
} UC_MessageType;

/**
 * Generic UC Message
 *
 * All communication in UC is through typed messages. The environment
 * provides inputs; parties produce outputs; the adversary delivers
 * protocol messages (modeling network control).
 */
typedef struct {
    UC_MessageType   type;                          /**< Message type */
    UC_PartyID       sender;                        /**< Sender PID */
    UC_PartyID       receiver;                      /**< Receiver PID */
    UC_SessionID     sid;                           /**< Session identifier */
    uint32_t         round;                         /**< Protocol round number */
    uint32_t         payload_len;                   /**< Payload length in bytes */
    uint8_t          payload[UC_MAX_MESSAGE_SIZE];  /**< Message payload */
} UC_Message;

/* ────────────────────────────────────────────
 * L1: Corruption Model
 * ──────────────────────────────────────────── */

/**
 * Corruption model type
 *
 * UC supports both static (fixed at setup) and adaptive (during execution)
 * corruption. Adaptive corruption models a stronger adversary.
 */
typedef enum {
    UC_CORRUPT_STATIC,        /**< Fixed corrupt set at protocol start */
    UC_CORRUPT_ADAPTIVE,      /**< Corruption can change during execution */
    UC_CORRUPT_SEMI_HONEST,   /**< Passive/honest-but-curious adversary */
    UC_CORRUPT_MALICIOUS,     /**< Active/Byzantine adversary */
    UC_CORRUPT_COVERT,        /**< Covert adversary (rational, risk-averse) */
} UC_CorruptionModel;

/**
 * Corruption status for a party
 *
 * Tracks whether a party is corrupted and in what mode.
 */
typedef struct {
    bool                is_corrupted;  /**< Whether this party is corrupted */
    UC_CorruptionModel  model;         /**< Corruption model */
    UC_PartyID          corruptor;     /**< PID of the corrupting adversary */
    uint32_t            corrupt_round; /**< Round when corruption occurred */
} UC_CorruptionState;

/* ────────────────────────────────────────────
 * L1: Environment & Execution
 * ──────────────────────────────────────────── */

/**
 * Execution statistics
 *
 * Collected after each UC experiment to verify polynomial-time bounds
 * and to provide traceability for indistinguishability analysis.
 */
typedef struct {
    uint64_t   total_rounds;       /**< Total protocol rounds executed */
    uint64_t   total_messages;     /**< Total messages exchanged */
    uint64_t   total_compute_ns;   /**< Computational cost in nanoseconds */
    uint64_t   adv_messages;       /**< Messages from/to adversary */
    uint32_t   parties_activated;  /**< Number of distinct parties activated */
    uint32_t   corruptions_done;   /**< Number of corruption events */
    double     env_advantage;      /**< Estimated distinguishing advantage */
} UC_ExecutionStats;

/**
 * Environment state
 *
 * The environment Z is an ITM that interacts with the protocol execution.
 * It provides inputs to parties, receives outputs, and at the end outputs
 * a single bit: 0 (ideal world) or 1 (real world) guess.
 */
typedef struct {
    UC_PartyID    pid;                           /**< Environment's own PID */
    UC_SessionID  sid;                           /**< Current session ID */
    UC_Message    input_queue[UC_MAX_ROUNDS];    /**< Pending inputs to deliver */
    uint32_t      input_head;                    /**< Queue head index */
    uint32_t      input_count;                   /**< Number of pending inputs */
    uint32_t      outputs_seen;                  /**< Number of outputs observed */
    bool          output_bit;                    /**< Final guess bit */
    uint64_t      random_tape[4];                /**< Random tape (simplified) */
    uint32_t      random_index;                  /**< Random tape position */
} UC_Environment;

/* ────────────────────────────────────────────
 * L2: Polynomial-Time Bonding
 * ──────────────────────────────────────────── */

/**
 * Complexity bounds for polynomial-time ITMs
 *
 * An ITM M is polynomial-time if there exists a polynomial p(·) such that
 * for all inputs x and random tapes, M(x) halts within p(|x|) steps.
 * In the UC framework, all parties, the adversary, and the environment
 * are required to be PPT (probabilistic polynomial-time) ITMs.
 */
typedef struct {
    uint64_t max_steps;           /**< Step bound for current activation */
    uint64_t steps_taken;         /**< Steps consumed so far */
    uint64_t max_messages;        /**< Max messages this ITM may send */
    double   time_bound_ns;       /**< Wall-clock time bound */
} UC_ComplexityBound;

/* ────────────────────────────────────────────
 * L2: Indistinguishability
 * ──────────────────────────────────────────── */

/**
 * Statistical distance accumulator
 *
 * Tracks the statistical distance between two probability ensembles.
 * In UC, the environment's distinguishing advantage must be negligible.
 */
typedef struct {
    double   sum_abs_diff;       /**< Σ|Pr[D(X_n)=1] - Pr[D(Y_n)=1]| */
    uint64_t samples;            /**< Number of samples taken */
    double   max_diff;           /**< Maximum single-sample difference */
    double   running_avg;        /**< Running average difference */
} UC_StatisticalDistance;

/* ────────────────────────────────────────────
 * L3: ITM Activation Schedule
 * ──────────────────────────────────────────── */

/**
 * Activation token
 *
 * The UC framework uses an activation-driven execution model.
 * At any point, exactly one ITM is active. When it sends a message,
 * the recipient becomes active. This models sequential composition
 * without explicit concurrency.
 */
typedef enum {
    UC_ACTIVE_ENV,        /**< Environment Z is active */
    UC_ACTIVE_PARTY,      /**< A protocol party is active */
    UC_ACTIVE_ADVERSARY,  /**< Adversary A is active */
    UC_ACTIVE_IDEAL,      /**< Ideal functionality F is active */
    UC_ACTIVE_SIMULATOR,  /**< Simulator S is active */
} UC_ActivationType;

/* ────────────────────────────────────────────
 * L2: Indistinguishability Results
 * ──────────────────────────────────────────── */

/**
 * Distinguishability outcome
 *
 * After a UC experiment, the environment outputs a guess bit.
 * Multiple experiments are run to estimate the distinguishing advantage.
 */
typedef enum {
    UC_INDISTINGUISHABLE,       /**< Adv ≤ negl(λ): indistinguishable */
    UC_DISTINGUISHABLE,         /**< Adv > negl(λ): distinguishable */
    UC_INDETERMINATE,           /**< Insufficient data to determine */
} UC_DistinguishResult;

/* ────────────────────────────────────────────
 * Function Declarations
 * ──────────────────────────────────────────── */

/**
 * Initialize the UC framework with a given security parameter.
 *
 * @param lambda    Security parameter in bits (typically 128).
 * @param stat_param Statistical security parameter (typically 40).
 */
void uc_framework_init(uint32_t lambda, uint32_t stat_param);

/**
 * Clean up framework resources.
 */
void uc_framework_cleanup(void);

/**
 * Initialize a UC environment Z with a fresh random tape.
 *
 * @param env  Pointer to environment structure.
 * @param pid  Party ID for the environment.
 * @param sid  Session ID for this execution.
 */
void uc_env_init(UC_Environment *env, UC_PartyID pid, UC_SessionID sid);

/**
 * Environment Z produces the next input for some party.
 * Returns true if there are more inputs to deliver.
 *
 * @param env     The environment.
 * @param target  Output: which party should receive the input.
 * @param msg     Output: the input message to deliver.
 * @return true   if a message was produced, false if environment is done.
 */
bool uc_env_next_input(UC_Environment *env, UC_PartyID *target, UC_Message *msg);

/**
 * Environment Z receives an output from a party.
 *
 * @param env  The environment.
 * @param msg  The output message produced by a party.
 */
void uc_env_receive_output(UC_Environment *env, const UC_Message *msg);

/**
 * Environment Z produces its final output bit.
 *
 * @param env  The environment.
 * @return 0 or 1: the environment's guess.
 */
bool uc_env_final_output(UC_Environment *env);

/**
 * Initialize a corruption state tracker.
 *
 * @param cs    Corruption state to initialize.
 * @param model Corruption model for this execution.
 */
void uc_corruption_init(UC_CorruptionState *cs, UC_CorruptionModel model);

/**
 * Record a corruption event.
 *
 * @param cs     Corruption state to update.
 * @param target Party being corrupted.
 * @param round  Round number when corruption occurs.
 */
void uc_corruption_record(UC_CorruptionState *cs, UC_PartyID target, uint32_t round);

/**
 * Create a new session identifier from raw bytes.
 *
 * @param sid   Output session ID.
 * @param data  Raw identifier bytes.
 * @param len   Length of raw data (max UC_SESSION_ID_LEN).
 * @param seq   Sequence number for sub-sessions.
 */
void uc_sid_create(UC_SessionID *sid, const uint8_t *data, size_t len, uint32_t seq);

/**
 * Create a party identifier.
 *
 * @param pid    Output party ID.
 * @param index  Numeric index of the party.
 * @param label  Human-readable label (hashed into id).
 */
void uc_pid_create(UC_PartyID *pid, uint32_t index, const char *label);

/**
 * Compare two session IDs for equality.
 *
 * @param a  First SID.
 * @param b  Second SID.
 * @return true if equal.
 */
bool uc_sid_equal(const UC_SessionID *a, const UC_SessionID *b);

/**
 * Compare two party IDs for equality.
 *
 * @param a  First PID.
 * @param b  Second PID.
 * @return true if equal.
 */
bool uc_pid_equal(const UC_PartyID *a, const UC_PartyID *b);

/**
 * Create a UC message.
 *
 * @param msg      Output message.
 * @param type     Message type.
 * @param sender   Sender PID.
 * @param receiver Receiver PID.
 * @param sid      Session ID.
 * @param round    Round number.
 * @param payload  Payload data.
 * @param len      Payload length.
 */
void uc_msg_create(UC_Message *msg, UC_MessageType type,
                   UC_PartyID sender, UC_PartyID receiver,
                   UC_SessionID sid, uint32_t round,
                   const uint8_t *payload, size_t len);

/**
 * Initialize execution statistics tracking.
 *
 * @param stats  Statistics structure to initialize.
 */
void uc_stats_init(UC_ExecutionStats *stats);

/**
 * Update execution statistics with a new message event.
 *
 * @param stats     Statistics tracker.
 * @param msg       Message that was processed.
 * @param compute_ns Computational cost in nanoseconds.
 */
void uc_stats_update(UC_ExecutionStats *stats, const UC_Message *msg,
                     uint64_t compute_ns);

/**
 * Initialize statistical distance tracking.
 *
 * @param sd  Statistical distance structure.
 */
void uc_stat_dist_init(UC_StatisticalDistance *sd);

/**
 * Record a sample for indistinguishability testing.
 *
 * @param sd     Statistical distance tracker.
 * @param real_output  Environment output bit from real-world execution.
 * @param ideal_output Environment output bit from ideal-world execution.
 */
void uc_stat_dist_record(UC_StatisticalDistance *sd,
                          bool real_output, bool ideal_output);

/**
 * Determine whether two ensembles are computationally indistinguishable.
 *
 * @param sd       Accumulated statistical distance data.
 * @param lambda   Security parameter.
 * @return UC_INDISTINGUISHABLE if advantage is negligible.
 */
UC_DistinguishResult uc_stat_dist_conclude(const UC_StatisticalDistance *sd,
                                            uint32_t lambda);

/**
 * Simple hash function for generating identifiers.
 * Uses FNV-1a for efficient, non-cryptographic hashing of labels.
 *
 * @param data   Input data.
 * @param len    Length of input.
 * @return 32-bit FNV-1a hash.
 */
uint32_t uc_hash_fnv1a(const void *data, size_t len);

/**
 * Simple PRG using a linear congruential generator chained with basic mixing.
 * For pedagogical illustration of random tape usage in UC.
 *
 * @param seed    64-bit seed value.
 * @param output  Output buffer.
 * @param len     Number of bytes to generate.
 */
void uc_prg_simple(uint64_t seed, uint8_t *output, size_t len);

/* Additional operations declared for implementations */
uint32_t uc_framework_get_lambda(void);
uint32_t uc_framework_get_stat_param(void);
bool uc_framework_is_initialized(void);
double uc_negl_value(void);

int uc_sid_compare(const UC_SessionID *a, const UC_SessionID *b);
void uc_sid_random(UC_SessionID *sid);
void uc_pid_random(UC_PartyID *pid, uint32_t index);

bool uc_msg_is_for(const UC_Message *msg, const UC_PartyID *pid);
bool uc_msg_in_session(const UC_Message *msg, const UC_SessionID *sid);

void uc_env_inject_input(UC_Environment *env, const UC_Message *msg,
                          UC_PartyID target);

bool uc_corruption_reveals_state(const UC_CorruptionState *cs);

bool uc_complexity_is_polynomial(const UC_ComplexityBound *bounds,
                                  uint32_t lambda);
bool uc_is_negligible(double value, uint32_t lambda);

uint64_t uc_time_now_ns(void);

void uc_msg_print(const UC_Message *msg);
void uc_sid_print(const UC_SessionID *sid);
void uc_env_print(const UC_Environment *env);

#endif /* UC_FRAMEWORK_H */