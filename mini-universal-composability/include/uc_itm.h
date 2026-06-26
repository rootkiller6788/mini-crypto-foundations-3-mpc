/**
 * mini-universal-composability — Interactive Turing Machine (ITM)
 *
 * The ITM is the fundamental computational model of the UC framework.
 * An ITM has: a state, input/output/communication tapes, a random tape,
 * and a transition function δ: Q × Σ → Q × Σ × {L,R,HALT}.
 * In UC, all participants (parties, adversary, environment, ideal
 * functionality, simulator) are modeled as probabilistic polynomial-time
 * ITMs.
 *
 * Reference: Canetti, "Universally Composable Security", J.ACM 2020, §2.
 *
 * Knowledge coverage:
 *   L1: ITM definition — state, tapes, transition function
 *   L2: PPT ITM — polynomial-time bound, probabilistic transitions
 *   L3: state machine — formal state space, tape alphabet
 *   L4: composition — subroutine ITMs, session-respecting property
 *   L5: ITM activation — message-driven scheduling
 */

#ifndef UC_ITM_H
#define UC_ITM_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "uc_framework.h"

/* ────────────────────────────────────────────
 * L1: ITM State Definition
 * ──────────────────────────────────────────── */

/** Maximum number of states an ITM may have */
#define UC_ITM_MAX_STATES          32

/** Maximum transitions per state */
#define UC_ITM_MAX_TRANSITIONS     8

/** ITM tape alphabet size (bytes) */
#define UC_ITM_TAPE_ALPHABET_SIZE  256

/** Maximum tape length (kept small for stack allocation) */
#define UC_ITM_MAX_TAPE_LEN        4096

/**
 * ITM State ID
 *
 * Each state has a unique numeric identifier within the ITM.
 * The initial state is always 0.
 */
typedef uint32_t UC_ITM_StateID;

/**
 * ITM Tape Direction
 *
 * Analogous to Turing Machine tape head movement.
 * In UC, this models message routing decisions.
 */
typedef enum {
    UC_TAPE_STAY,      /**< Head stays in place */
    UC_TAPE_LEFT,      /**< Move head left (send to previous party) */
    UC_TAPE_RIGHT,     /**< Move head right (send to next party) */
    UC_TAPE_SEND,      /**< Send to specific party */
    UC_TAPE_HALT,      /**< Halt computation */
} UC_TapeDirection;

/**
 * ITM Tape Symbol
 *
 * Each cell on the ITM's tapes contains a symbol.
 * For UC ITMs, symbols are bytes.
 */
typedef uint8_t UC_ITM_Symbol;

/* ────────────────────────────────────────────
 * L3: ITM Tape Structure
 * ──────────────────────────────────────────── */

/**
 * UC ITM Input/Output Tape
 *
 * Each ITM has multiple tapes: identity tape, input tape, output tape,
 * communication tape, random tape, and work tape. In UC, communication
 * happens via the communication tape which interfaces with the message
 * delivery system.
 */
typedef struct {
    UC_ITM_Symbol  cells[UC_ITM_MAX_TAPE_LEN];  /**< Tape cells */
    uint32_t        head_pos;                     /**< Head position */
    uint32_t        length;                       /**< Current tape length */
    uint32_t        capacity;                     /**< Maximum capacity */
} UC_ITM_Tape;

/**
 * ITM Transition Rule
 *
 * δ(state, symbol) → (next_state, write_symbol, direction)
 * This is the classical TM transition function extended with
 * probabilistic choice and message routing.
 */
typedef struct {
    UC_ITM_StateID   from_state;     /**< Source state */
    UC_ITM_Symbol    read_symbol;    /**< Symbol read from tape */
    UC_ITM_StateID   to_state;       /**< Destination state */
    UC_ITM_Symbol    write_symbol;   /**< Symbol to write */
    UC_TapeDirection direction;       /**< Tape head movement */
    UC_MessageType    msg_action;      /**< Message action (if SEND) */
    double            probability;     /**< Transition probability (for prob. ITM) */
    bool              is_active;       /**< Whether this transition is enabled */
} UC_ITM_Transition;

/* ────────────────────────────────────────────
 * L1: ITM Core Structure
 * ──────────────────────────────────────────── */

/**
 * Interactive Turing Machine (ITM)
 *
 * A probabilistic polynomial-time ITM as defined in the UC framework.
 * M = (Q, Σ, δ, q₀, q_accept, q_reject) with additional structure for
 * message-passing and session management.
 */
typedef struct {
    UC_PartyID        identity;                          /**< ITM identity (PID) */
    UC_SessionID      session;                           /**< Session this ITM belongs to */
    UC_ITM_StateID    current_state;                     /**< Current state q ∈ Q */
    UC_ITM_StateID    initial_state;                     /**< Initial state q₀ */
    UC_ITM_StateID    accept_state;                      /**< Accepting/halting state */
    UC_ITM_StateID    reject_state;                      /**< Rejecting state */

    UC_ITM_Tape       input_tape;                        /**< Input tape (from env) */
    UC_ITM_Tape       output_tape;                       /**< Output tape (to env) */
    UC_ITM_Tape       comm_tape;                         /**< Communication tape */
    UC_ITM_Tape       random_tape;                       /**< Random tape r ← {0,1}^∞ */
    UC_ITM_Tape       work_tape;                         /**< Work/scratch tape */

    UC_ITM_Transition transitions[UC_ITM_MAX_STATES][UC_ITM_MAX_TRANSITIONS];
    uint8_t           transition_count[UC_ITM_MAX_STATES]; /**< #transitions per state */

    UC_ComplexityBound bounds;                           /**< Polynomial-time bounds */
    UC_CorruptionState corruption;                       /**< Corruption status */
    bool              is_initialized;                    /**< Whether ITM is set up */
    uint64_t          activation_count;                  /**< Number of times activated */
    uint64_t          messages_sent;                     /**< Outgoing message count */
    bool              halted;                            /**< Has ITM halted? */
} UC_ITM;

/* ────────────────────────────────────────────
 * L2: Probabilistic ITM
 * ──────────────────────────────────────────── */

/**
 * Random tape generation context
 *
 * In UC, each ITM has an infinite random tape r ← {0,1}^∞.
 * We model this as a PRG-seeded expandable tape.
 */
typedef struct {
    uint64_t   seed;           /**< PRG seed */
    uint64_t   counter;        /**< Bytes consumed from random tape */
    uint8_t    buffer[64];     /**< Current PRG output block */
    uint8_t    buffer_pos;     /**< Position within buffer */
} UC_RandomTape;

/* ────────────────────────────────────────────
 * Function Declarations
 * ──────────────────────────────────────────── */

/**
 * Initialize an ITM with given identity and session.
 *
 * @param itm      ITM to initialize.
 * @param pid      Party identifier.
 * @param sid      Session identifier.
 */
void uc_itm_init(UC_ITM *itm, UC_PartyID pid, UC_SessionID sid);

/**
 * Reset an ITM to its initial state, clearing all tapes.
 *
 * @param itm  ITM to reset.
 */
void uc_itm_reset(UC_ITM *itm);

/**
 * Add a transition rule to an ITM's state machine.
 *
 * @param itm    ITM to modify.
 * @param trans  Transition rule to add.
 * @return true  if added successfully (state has room).
 */
bool uc_itm_add_transition(UC_ITM *itm, const UC_ITM_Transition *trans);

/**
 * Get a specific transition from a state for a given symbol.
 * Returns the first matching transition, or NULL if none.
 *
 * @param itm     ITM to query.
 * @param state   Source state.
 * @param symbol  Read symbol.
 * @return pointer to transition, or NULL.
 */
const UC_ITM_Transition *uc_itm_get_transition(const UC_ITM *itm,
                                                UC_ITM_StateID state,
                                                UC_ITM_Symbol symbol);

/**
 * Execute one step of the ITM:
 *   1. Read current symbol from input tape
 *   2. Find matching transition (or probabilistic choice)
 *   3. Write symbol, move head, update state
 *
 * @param itm     ITM to step.
 * @return UC_TAPE_HALT if ITM halted, else the direction taken.
 */
UC_TapeDirection uc_itm_step(UC_ITM *itm);

/**
 * Run the ITM until it halts or exceeds its step bound.
 *
 * @param itm   ITM to run.
 * @return Number of steps executed.
 */
uint64_t uc_itm_run(UC_ITM *itm);

/**
 * Write a message onto the ITM's communication tape.
 *
 * @param itm  ITM to write to.
 * @param msg  Message to write.
 */
void uc_itm_write_message(UC_ITM *itm, const UC_Message *msg);

/**
 * Read a message from the ITM's input tape.
 * The ITM's input tape is filled by the environment or the adversary.
 *
 * @param itm  ITM to read from.
 * @param msg  Output: message read from the tape.
 * @return true if a complete message was read.
 */
bool uc_itm_read_message(UC_ITM *itm, UC_Message *msg);

/**
 * Feed input to the ITM (called by the environment).
 *
 * @param itm   ITM to feed.
 * @param input Input message.
 */
void uc_itm_feed_input(UC_ITM *itm, const UC_Message *input);

/**
 * Get the ITM's current output message (if any on output tape).
 *
 * @param itm  ITM to read from.
 * @param msg  Output message.
 * @return true if output is available.
 */
bool uc_itm_get_output(UC_ITM *itm, UC_Message *msg);

/**
 * Mark the ITM as corrupted.
 *
 * @param itm   ITM to corrupt.
 * @param model Corruption model.
 * @param round Round of corruption.
 */
void uc_itm_corrupt(UC_ITM *itm, UC_CorruptionModel model, uint32_t round);

/**
 * Check if the ITM is corrupted.
 *
 * @param itm  ITM to check.
 * @return true if corrupted.
 */
bool uc_itm_is_corrupted(const UC_ITM *itm);

/**
 * Initialize a random tape from a seed.
 *
 * @param tape  Random tape to initialize.
 * @param seed  PRG seed value.
 */
void uc_tape_init(UC_RandomTape *tape, uint64_t seed);

/**
 * Read n random bytes from the random tape.
 *
 * @param tape   Random tape.
 * @param buf    Output buffer.
 * @param n      Number of bytes to read.
 */
void uc_tape_read_bytes(UC_RandomTape *tape, uint8_t *buf, size_t n);

/**
 * Read a random bit from the random tape (for probabilistic transitions).
 *
 * @param tape  Random tape.
 * @return 0 or 1.
 */
uint8_t uc_tape_read_bit(UC_RandomTape *tape);

/**
 * Copy an ITM tape (for state replication in simulator).
 *
 * @param dst  Destination tape.
 * @param src  Source tape.
 */
void uc_tape_copy(UC_ITM_Tape *dst, const UC_ITM_Tape *src);

/**
 * Clear an ITM tape.
 *
 * @param tape  Tape to clear.
 */
void uc_tape_clear(UC_ITM_Tape *tape);

/**
 * Write a byte to the tape at current head position.
 *
 * @param tape    Tape.
 * @param symbol  Byte to write.
 */
void uc_tape_write(UC_ITM_Tape *tape, UC_ITM_Symbol symbol);

/**
 * Read the byte at the current head position.
 *
 * @param tape  Tape.
 * @return Byte at head.
 */
UC_ITM_Symbol uc_tape_read(const UC_ITM_Tape *tape);

/**
 * Move the tape head in the specified direction.
 *
 * @param tape      Tape.
 * @param direction Direction to move.
 */
void uc_tape_move(UC_ITM_Tape *tape, UC_TapeDirection direction);

/**
 * Check if the ITM has halted (reached accept or reject state).
 *
 * @param itm  ITM to check.
 * @return true if halted.
 */
bool uc_itm_has_halted(const UC_ITM *itm);

/**
 * Count transitions defined for a given state.
 *
 * @param itm    ITM to inspect.
 * @param state  State ID.
 * @return Number of transitions from this state.
 */
uint8_t uc_itm_transition_count(const UC_ITM *itm, UC_ITM_StateID state);

/**
 * Serialize ITM configuration for composition analysis.
 *
 * @param itm    ITM to serialize.
 * @param buf    Output buffer.
 * @param buflen Buffer length.
 * @return Bytes written.
 */
size_t uc_itm_serialize(const UC_ITM *itm, uint8_t *buf, size_t buflen);

/**
 * Deserialize ITM configuration.
 *
 * @param itm    ITM to restore.
 * @param buf    Serialized data.
 * @param buflen Length of serialized data.
 * @return true if successful.
 */
bool uc_itm_deserialize(UC_ITM *itm, const uint8_t *buf, size_t buflen);

#endif /* UC_ITM_H */