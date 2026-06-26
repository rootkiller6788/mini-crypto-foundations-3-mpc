/**
 * mini-universal-composability — Simulator (Adversary in Ideal World)
 *
 * In the UC framework, security is defined by comparing two worlds:
 *
 *   Real world:  EXEC[π, A, Z] — protocol π running with real adversary A
 *   Ideal world: EXEC[φ, S, Z] — ideal protocol φ with simulator S
 *
 * The simulator S is an ITM that operates in the ideal world. Its job is
 * to "fool" the environment Z into behaving as if it were in the real
 * world. S interacts with the ideal functionality F and produces a
 * simulated view for Z that is indistinguishable from the real execution.
 *
 * Key insight (Canetti 2001): S must internally run a copy of A (the
 * "dummy adversary" reduction). S receives messages from A (which it
 * controls), translates them into interactions with F, and feeds back
 * simulated protocol messages.
 *
 * Reference: Canetti, J.ACM 2020, §3 (The UC definition), §6 (Simulation).
 *
 * Knowledge coverage:
 *   L1: simulator definition, ideal adversary
 *   L2: simulation-based security, indistinguishability
 *   L3: simulator state machine, view reconstruction
 *   L4: dummy adversary theorem: security wrt dummy A ⇒ security ∀ A
 *   L5: simulator construction strategies (rewinding, straight-line)
 *   L7: TLS 1.3 handshake simulation, signal protocol analysis
 */

#ifndef UC_SIMULATOR_H
#define UC_SIMULATOR_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "uc_framework.h"
#include "uc_itm.h"
#include "uc_ideal.h"

/* ────────────────────────────────────────────
 * L1: Simulator Core
 * ──────────────────────────────────────────── */

/**
 * Simulator mode
 *
 * The simulator can operate in different modes depending on the
 * security analysis being performed.
 */
typedef enum {
    UC_SIM_BLACKBOX,       /**< Black-box simulator (uses A as oracle) */
    UC_SIM_NON_BLACKBOX,   /**< Non-black-box (uses A's code) */
    UC_SIM_STRAIGHT_LINE,  /**< Straight-line (no rewinding) */
    UC_SIM_REWINDING,      /**< Rewinding simulator (resets A's state) */
} UC_SimulatorMode;

/**
 * Simulator state
 *
 * A simulator S for protocol π emulating φ. S interacts with the ideal
 * functionality F_φ and internally runs a copy of the real-world adversary A.
 */
typedef struct {
    UC_PartyID         identity;                       /**< Simulator's PID */
    UC_SessionID       session;                        /**< Session ID */
    UC_SimulatorMode   mode;                           /**< Simulation mode */
    UC_IdealType       target_functionality;           /**< Which F is being emulated */
    UC_RandomTape      random_tape;                    /**< Simulator's random tape */

    /* Internal copy of the real-world adversary */
    UC_ITM             internal_adversary;             /**< Internal A instance */
    bool               adversary_initialized;          /**< Whether A is set up */

    /* Protocol message transcript (simulated view) */
    UC_Message         transcript[UC_MAX_ROUNDS];      /**< Simulated transcript */
    uint32_t           transcript_len;                 /**< Number of messages */

    /* Communication with ideal functionality */
    uint32_t           msgs_to_ideal;                  /**< Messages sent to F */
    uint32_t           msgs_from_ideal;                /**< Messages received from F */

    /* Corrupted party state (for simulation) */
    UC_CorruptionState corruptions[UC_MAX_CORRUPTIONS]; /**< Corrupted party states */
    uint32_t           num_corruptions;                 /**< Number of corruptions */

    /* Simulation statistics */
    uint64_t           total_sim_steps;                 /**< Simulator steps taken */
    bool               extraction_successful;           /**< Witness extraction done? */
    double             simulation_quality;              /**< Simulated view quality metric */
} UC_Simulator;

/* ────────────────────────────────────────────
 * L2: View Reconstruction
 * ──────────────────────────────────────────── */

/**
 * Simulated view fragment
 *
 * A portion of the environment's view that the simulator must recreate.
 * In UC, the environment sees:
 *   - All outputs of honest parties
 *   - All communication of the adversary
 *   - Its own random tape (known to Z)
 */
typedef struct {
    UC_Message  outputs[UC_MAX_PARTIES];     /**< Honest party outputs */
    uint32_t    num_outputs;                  /**< Number of outputs */
    UC_Message  adv_messages[UC_MAX_ROUNDS];  /**< Adversary's messages */
    uint32_t    num_adv_messages;             /**< Number of adv messages */
    UC_SessionID sid;                         /**< Session */
} UC_View;

/* ────────────────────────────────────────────
 * L4: Dummy Adversary
 * ──────────────────────────────────────────── */

/**
 * Dummy adversary mode
 *
 * The dummy adversary Ã simply forwards messages between Z and the
 * parties. Canetti proved that security against the dummy adversary
 * implies security against any PPT adversary. This simplifies proofs:
 * we only need to construct a simulator for Ã.
 */
typedef enum {
    UC_DUMMY_IDLE,            /**< Waiting for instruction */
    UC_DUMMY_DELIVER,         /**< Deliver message from party to party */
    UC_DUMMY_CORRUPT,         /**< Forward corruption request */
    UC_DUMMY_REPORT,          /**< Report to environment */
} UC_DummyState;

/**
 * Dummy adversary structure
 *
 * The dummy adversary Ã: upon receiving (send, sid, m) from Z, it
 * delivers m to the addressed party. Upon receiving a message from a
 * party, it reports to Z. This is the minimal adversary that gives Z
 * full control over the network.
 */
typedef struct {
    UC_DummyState   state;          /**< Current state */
    UC_Message      pending;        /**< Pending message to deliver */
    bool            has_pending;    /**< Is there a pending message? */
    UC_PartyID      corrupted[UC_MAX_CORRUPTIONS]; /**< Corrupted party list */
    uint32_t        num_corrupted;  /**< Number of corrupted parties */
    UC_SessionID    sid;            /**< Session */
} UC_DummyAdversary;

/* ────────────────────────────────────────────
 * L5: Extraction & Equivocation
 * ──────────────────────────────────────────── */

/**
 * Extraction result
 *
 * In many UC proofs, the simulator needs to extract a witness from
 * the adversary's messages (for soundness) or equivocate a commitment
 * (for zero-knowledge). These are core simulation techniques.
 */
typedef enum {
    UC_EXTRACT_NONE,          /**< No extraction attempted */
    UC_EXTRACT_SUCCESS,       /**< Witness successfully extracted */
    UC_EXTRACT_FAIL,          /**< Extraction failed */
    UC_EXTRACT_ABORT,         /**< Adversary aborted before extraction */
} UC_ExtractionResult;

/**
 * Extraction context for UC commitment schemes
 */
typedef struct {
    UC_ExtractionResult result;           /**< Extraction outcome */
    uint8_t             witness[256];     /**< Extracted witness */
    uint32_t            witness_len;      /**< Witness length */
    uint32_t            rounds_needed;    /**< Rounds of rewinding needed */
    bool                straight_line;    /**< Whether extraction was straight-line */
} UC_Extraction;

/**
 * Equivocation context for UC commitment schemes
 *
 * Equivocation is the simulator's ability to open a commitment to an
 * arbitrary value, used in the simulation of commitment protocols.
 */
typedef struct {
    bool     is_equivocable;       /**< Is the commitment equivocable? */
    uint8_t  trapdoor[128];       /**< Equivocation trapdoor */
    uint32_t trapdoor_len;        /**< Trapdoor length */
    uint8_t  original_value[256]; /**< Originally committed value */
    uint32_t original_len;        /**< Original value length */
    uint8_t  target_value[256];   /**< Value to open to */
    uint32_t target_len;          /**< Target value length */
} UC_Equivocation;

/* ────────────────────────────────────────────
 * Function Declarations
 * ──────────────────────────────────────────── */

/**
 * Initialize a simulator for a given target functionality.
 *
 * @param sim    Simulator to initialize.
 * @param pid    Simulator's party ID.
 * @param sid    Session ID.
 * @param target Target ideal functionality type.
 * @param mode   Simulation mode.
 */
void uc_simulator_init(UC_Simulator *sim, UC_PartyID pid, UC_SessionID sid,
                       UC_IdealType target, UC_SimulatorMode mode);

/**
 * Reset a simulator to its initial state.
 *
 * @param sim  Simulator to reset.
 */
void uc_simulator_reset(UC_Simulator *sim);

/**
 * Initialize the internal adversary that the simulator controls.
 *
 * @param sim     Simulator.
 * @param adv_pid Party ID for the internal adversary.
 */
void uc_simulator_set_adversary(UC_Simulator *sim, UC_PartyID adv_pid);

/**
 * Feed a message from the environment Z to the simulator.
 * The simulator processes it, possibly interacting with F or A.
 *
 * @param sim  Simulator.
 * @param msg  Message from Z.
 * @param resp Output response to Z (if any).
 * @return true if a response is produced.
 */
bool uc_simulator_feed_message(UC_Simulator *sim, const UC_Message *msg,
                               UC_Message *resp);

/**
 * Feed a message from the ideal functionality F to the simulator.
 *
 * @param sim  Simulator.
 * @param msg  Message from F.
 * @param resp Output: simulator's response to F (if any).
 * @return true if a response to F is produced.
 */
bool uc_simulator_feed_from_ideal(UC_Simulator *sim, const UC_Message *msg,
                                   UC_Message *resp);

/**
 * The simulator outputs its current simulated view to Z.
 *
 * @param sim   Simulator.
 * @param view  Output view structure.
 */
void uc_simulator_output_view(UC_Simulator *sim, UC_View *view);

/**
 * Record a corruption event in the simulator.
 *
 * @param sim     Simulator.
 * @param target  Corrupted party.
 * @param round   Round of corruption.
 */
void uc_simulator_corrupt(UC_Simulator *sim, UC_PartyID target, uint32_t round);

/**
 * Check if the simulator knows the internal state of a given party.
 *
 * @param sim     Simulator.
 * @param target  Party to check.
 * @return true if the simulator controls this party.
 */
bool uc_simulator_controls(const UC_Simulator *sim, UC_PartyID target);

/**
 * Initialize a dummy adversary.
 *
 * @param dummy  Dummy adversary structure.
 * @param sid    Session ID.
 */
void uc_dummy_init(UC_DummyAdversary *dummy, UC_SessionID sid);

/**
 * Process an environment instruction through the dummy adversary.
 *
 * @param dummy  Dummy adversary.
 * @param cmd    Environment command message.
 * @param result Output: resulting action message.
 * @return true if a message was produced.
 */
bool uc_dummy_process(UC_DummyAdversary *dummy, const UC_Message *cmd,
                      UC_Message *result);

/**
 * The dummy adversary reports a received message to Z.
 *
 * @param dummy  Dummy adversary.
 * @param msg    Received protocol message.
 * @param report Output: report to Z.
 */
void uc_dummy_report(UC_DummyAdversary *dummy, const UC_Message *msg,
                     UC_Message *report);

/**
 * Initialize an extraction context.
 *
 * @param ext  Extraction context.
 */
void uc_extract_init(UC_Extraction *ext);

/**
 * Attempt to extract a witness from adversary communication.
 *
 * @param ext         Extraction context.
 * @param transcript  Protocol transcript.
 * @param trans_len   Transcript length.
 * @param is_rewindable Whether rewinding is available.
 * @return Extraction result.
 */
UC_ExtractionResult uc_extract_witness(UC_Extraction *ext,
                                        const UC_Message *transcript,
                                        uint32_t trans_len,
                                        bool is_rewindable);

/**
 * Initialize an equivocation context.
 *
 * @param eq         Equivocation structure.
 * @param trapdoor   Equivocation trapdoor.
 * @param td_len     Trapdoor length.
 */
void uc_equivocate_init(UC_Equivocation *eq, const uint8_t *trapdoor, uint32_t td_len);

/**
 * Equivocate a commitment to a different value.
 *
 * @param eq            Equivocation context.
 * @param original      Originally committed value.
 * @param orig_len      Original value length.
 * @param target        Target value to open to.
 * @param target_len    Target value length.
 * @param opening       Output: fake opening information.
 * @param opening_len   Output: length of fake opening.
 * @return true if equivocation succeeded.
 */
bool uc_equivocate_commit(UC_Equivocation *eq,
                           const uint8_t *original, uint32_t orig_len,
                           const uint8_t *target, uint32_t target_len,
                           uint8_t *opening, uint32_t *opening_len);

/**
 * Measure the quality of the simulated view.
 *
 * @param sim  Simulator.
 * @return Quality score in [0,1] (1 = perfect simulation).
 */
double uc_simulator_quality(const UC_Simulator *sim);

/**
 * Run a complete simulation: feed all transcript messages through
 * the simulator and produce the simulated view.
 *
 * @param sim            Simulator.
 * @param transcript     Real-world transcript.
 * @param trans_len      Transcript length.
 * @param ideal_func     Ideal functionality to interact with.
 * @param view           Output simulated view.
 * @return true if simulation completed successfully.
 */
bool uc_simulator_run(UC_Simulator *sim,
                       const UC_Message *transcript, uint32_t trans_len,
                       UC_IdealFunctionality *ideal_func,
                       UC_View *view);

/**
 * Compare two views for indistinguishability.
 *
 * @param real_view    Real-world view.
 * @param ideal_view   Simulated view.
 * @param sd           Output statistical distance.
 */
void uc_view_compare(const UC_View *real_view, const UC_View *ideal_view,
                     UC_StatisticalDistance *sd);

#endif /* UC_SIMULATOR_H */