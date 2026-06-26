/**
 * mini-universal-composability — UC Composition Theorem
 *
 * The Universal Composition Theorem (Canetti 2001) is the cornerstone
 * of the UC framework. It states that if a protocol ρ UC-emulates an
 * ideal functionality F in the F'-hybrid model, then for any protocol π
 * that UC-emulates F', the composed protocol π^{F'/ρ} UC-emulates F.
 *
 * Formally:
 *   If ρ UC-emulates F in the G-hybrid model,
 *   and π UC-emulates G,
 *   then π^{G/ρ} UC-emulates F.
 *
 * This enables modular protocol design: replace ideal functionalities
 * with their realizations while preserving security.
 *
 * The theorem also covers:
 *   - Universal composition with joint state (JUC)
 *   - Generalized UC (GUC) with global setup
 *   - Concurrent general composition
 *
 * Reference: Canetti, "Universally Composable Security", J.ACM 2020, §7.
 * Reference: Canetti & Rabin, "Universal Composition with Joint State", CRYPTO 2003.
 *
 * Knowledge coverage:
 *   L1: composition operator, hybrid model, composed protocol
 *   L2: polynomial-time preservation under composition
 *   L3: formal composition graph, session hierarchy
 *   L4: UC composition theorem proof (hybrid argument)
 *   L5: subroutine-respecting composition, session management
 *   L7: TLS 1.3 as composition of sub-protocols
 *   L8: generalized UC composition with joint state
 *   L9: post-quantum composition
 */

#ifndef UC_COMPOSITION_H
#define UC_COMPOSITION_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "uc_framework.h"
#include "uc_itm.h"
#include "uc_ideal.h"
#include "uc_simulator.h"

/* ────────────────────────────────────────────
 * L1: Composition Operator Types
 * ──────────────────────────────────────────── */

/**
 * Composition mode
 */
typedef enum {
    UC_COMPOSE_PARALLEL,      /**< Parallel composition (same session) */
    UC_COMPOSE_SEQUENTIAL,    /**< Sequential composition (ordered) */
    UC_COMPOSE_NESTED,        /**< Nested composition (sub-protocol calls) */
    UC_COMPOSE_UNIVERSAL,     /**< Universal composition (full generality) */
    UC_COMPOSE_JOINT_STATE,   /**< Joint-state composition (shared setup) */
} UC_CompositionMode;

/**
 * Hybrid model identifier
 *
 * A protocol π^F indicates that π operates in the F-hybrid model:
 * parties can make ideal calls to F as a subroutine.
 */
typedef struct {
    UC_IdealType  functionality;   /**< The ideal functionality F */
    UC_SessionID  subsession;      /**< Sub-session for F-hybrid calls */
    uint32_t      call_count;      /**< Number of calls made to F */
    bool          is_replaced;     /**< Whether F has been replaced by ρ */
} UC_HybridModel;

/* ────────────────────────────────────────────
 * L3: Composition Graph
 * ──────────────────────────────────────────── */

/**
 * Protocol node in a composition graph
 *
 * Represents one protocol instance. The composition graph is a DAG
 * where edges represent "calls" (subroutine relationships).
 */
typedef struct {
    uint32_t        node_id;         /**< Unique node identifier */
    UC_SessionID    session;         /**< Session ID for this instance */
    UC_IdealType    functionality;   /**< Realized functionality (or UC_NONE) */
    uint32_t        parent_count;    /**< Number of parent protocols */
    uint32_t        child_count;     /**< Number of child sub-protocols */
    uint32_t        parent_ids[UC_MAX_SUB_SESSIONS];  /**< Parent node IDs */
    uint32_t        child_ids[UC_MAX_SUB_SESSIONS];   /**< Child node IDs */
    bool            is_realized;     /**< Whether realized by a concrete protocol */
    uint32_t        depth;           /**< Depth in composition tree */
} UC_ProtocolNode;

/**
 * Composition graph
 *
 * Tracks the full composition hierarchy of a UC protocol execution.
 * The root node corresponds to the top-level protocol.
 * Each node below represents a subroutine instance.
 */
typedef struct {
    UC_ProtocolNode  nodes[UC_MAX_SUB_SESSIONS * 8];  /**< All nodes */
    uint32_t         node_count;                       /**< Number of nodes */
    uint32_t         root_id;                          /**< Root node ID */
    UC_CompositionMode mode;                            /**< Composition mode */
} UC_CompositionGraph;

/* ────────────────────────────────────────────
 * L2: Poly-Time Preservation
 * ──────────────────────────────────────────── */

/**
 * Complexity bound analysis under composition
 *
 * The composition theorem requires that the composed protocol remains
 * polynomial-time. If each sub-protocol is PPT and the number of
 * sub-calls is polynomial, the composed protocol is PPT.
 */
typedef struct {
    uint64_t   component_bounds[UC_MAX_SUB_SESSIONS]; /**< Per-component bounds */
    uint32_t   component_count;                        /**< Number of components */
    uint64_t   total_bound;                            /**< Aggregate bound */
    uint64_t   overhead;                               /**< Composition overhead */
    bool       is_polynomial;                          /**< Bound is polynomial in λ */
} UC_CompositionBounds;

/* ────────────────────────────────────────────
 * L4: Composition Theorem Verification
 * ──────────────────────────────────────────── */

/**
 * Composition security verdict
 *
 * Result of verifying whether a composed protocol maintains security.
 */
typedef enum {
    UC_COMPOSE_SECURE,          /**< Composed protocol is UC-secure */
    UC_COMPOSE_INSECURE,        /**< Composition breaks security */
    UC_COMPOSE_UNVERIFIED,      /**< Not yet verified */
    UC_COMPOSE_CONDITIONAL,     /**< Secure under additional assumptions */
} UC_CompositionSecurity;

/**
 * Composition proof state
 *
 * Tracks the state of a composition theorem verification.
 * The proof uses a hybrid argument: replace one component at a time
 * and bound the distinguishing advantage.
 */
typedef struct {
    UC_CompositionSecurity verdict;          /**< Security verdict */
    double                  total_advantage;  /**< Σ advantage across hybrids */
    uint32_t                num_hybrids;      /**< Number of hybrid steps */
    double                  negl_threshold;   /**< Negligibility threshold */
    bool                    proof_complete;   /**< Is the proof finished? */
} UC_CompositionProof;

/* ────────────────────────────────────────────
 * L7: Applied Composition (TLS 1.3 Example)
 * ──────────────────────────────────────────── */

/**
 * TLS 1.3 handshake as a composed UC protocol
 *
 * TLS 1.3 can be decomposed into:
 *   1. Key exchange (ECDHE) — UC-secure key exchange
 *   2. Server authentication (Certificate + signature)
 *   3. Key derivation (HKDF)
 *   4. Record layer encryption (AEAD)
 *
 * Each sub-protocol is analyzed in a separate ideal functionality,
 * then composed to prove TLS 1.3 security.
 */
typedef struct {
    UC_ProtocolNode  key_exchange;       /**< (EC)DHE sub-protocol */
    UC_ProtocolNode  authentication;     /**< Certificate + signature */
    UC_ProtocolNode  key_derivation;     /**< HKDF sub-protocol */
    UC_ProtocolNode  record_layer;       /**< AEAD sub-protocol */
    bool             all_secure;         /**< All components individually secure */
} UC_TLS13_Composition;

/* ────────────────────────────────────────────
 * Function Declarations
 * ──────────────────────────────────────────── */

/**
 * Initialize a composition graph.
 *
 * @param graph  Composition graph to initialize.
 * @param mode   Composition mode.
 * @param root_sid Root session ID.
 */
void uc_composition_graph_init(UC_CompositionGraph *graph,
                                UC_CompositionMode mode, UC_SessionID root_sid);

/**
 * Add a protocol node as a subroutine of a parent node.
 *
 * @param graph      Composition graph.
 * @param parent_id  Parent node ID.
 * @param func       Functionality this protocol realizes.
 * @param sid        Session ID for the new instance.
 * @return New node ID, or UINT32_MAX on failure.
 */
uint32_t uc_composition_add_node(UC_CompositionGraph *graph,
                                  uint32_t parent_id,
                                  UC_IdealType func,
                                  UC_SessionID sid);

/**
 * Compute the depth of each node in the composition graph.
 *
 * @param graph  Composition graph.
 */
void uc_composition_compute_depths(UC_CompositionGraph *graph);

/**
 * Check if the composition graph is acyclic (valid subroutine structure).
 *
 * @param graph  Composition graph.
 * @return true if acyclic.
 */
bool uc_composition_is_acyclic(const UC_CompositionGraph *graph);

/**
 * Initialize composition bounds analysis.
 *
 * @param bounds  Composition bounds structure.
 */
void uc_composition_bounds_init(UC_CompositionBounds *bounds);

/**
 * Add a component's complexity bound to the composition analysis.
 *
 * @param bounds        Composition bounds.
 * @param component_bound Complexity bound of one sub-protocol.
 */
void uc_composition_bounds_add(UC_CompositionBounds *bounds,
                                uint64_t component_bound);

/**
 * Compute the total complexity bound: Σ p_i(λ) + poly(λ) overhead.
 *
 * @param bounds  Composition bounds.
 * @param lambda  Security parameter.
 */
void uc_composition_bounds_compute(UC_CompositionBounds *bounds, uint32_t lambda);

/**
 * Initialize a composition proof.
 *
 * @param proof  Composition proof.
 * @param threshold Negligibility threshold (e.g., 2^{-40}).
 */
void uc_composition_proof_init(UC_CompositionProof *proof, double threshold);

/**
 * Add a hybrid step to the composition proof.
 *
 * @param proof      Composition proof.
 * @param advantage  Distinguishing advantage of this hybrid step.
 */
void uc_composition_proof_add_hybrid(UC_CompositionProof *proof, double advantage);

/**
 * Conclude the composition proof.
 * Sets verdict to SECURE if total_advantage ≤ negl_threshold.
 *
 * @param proof  Composition proof.
 */
void uc_composition_proof_conclude(UC_CompositionProof *proof);

/**
 * Get the composition security verdict.
 *
 * @param proof  Composition proof.
 * @return Security verdict.
 */
UC_CompositionSecurity uc_composition_get_verdict(const UC_CompositionProof *proof);

/**
 * Initialize a Hybrid Model descriptor.
 *
 * @param hybrid        Hybrid model.
 * @param functionality  Ideal functionality F.
 * @param sid            Sub-session ID.
 */
void uc_hybrid_init(UC_HybridModel *hybrid, UC_IdealType functionality,
                     UC_SessionID sid);

/**
 * Increment the call counter for a hybrid model.
 *
 * @param hybrid  Hybrid model.
 */
void uc_hybrid_call(UC_HybridModel *hybrid);

/**
 * Mark a hybrid functionality as replaced by a real protocol.
 *
 * @param hybrid  Hybrid model.
 */
void uc_hybrid_replace(UC_HybridModel *hybrid);

/**
 * Check if the hybrid model is saturated (too many calls).
 *
 * @param hybrid  Hybrid model.
 * @return true if call count exceeds polynomial bound.
 */
bool uc_hybrid_is_saturated(const UC_HybridModel *hybrid);

/**
 * Initialize a TLS 1.3 composition structure.
 *
 * @param tls   TLS composition.
 * @param sid   Session ID.
 */
void uc_tls13_composition_init(UC_TLS13_Composition *tls, UC_SessionID sid);

/**
 * Verify that all sub-protocols in a TLS 1.3 composition are secure.
 *
 * @param tls  TLS composition.
 * @return true if all components are individually UC-secure.
 */
bool uc_tls13_verify_all(const UC_TLS13_Composition *tls);

/**
 * The core composition theorem: compose a protocol π with sub-protocol ρ.
 *
 * Given:
 *   ρ UC-emulates G  (proof_rho)
 *   π UC-emulates F in G-hybrid model  (proof_pi)
 * Then:
 *   π^{G/ρ} UC-emulates F
 *
 * This function verifies the composition proof.
 *
 * @param proof_rho  Proof that ρ emulates G.
 * @param proof_pi   Proof that π emulates F in G-hybrid.
 * @param combined   Output: combined composition proof.
 * @return true if composition theorem holds.
 */
bool uc_universal_composition_theorem(
    const UC_CompositionProof *proof_rho,
    const UC_CompositionProof *proof_pi,
    UC_CompositionProof *combined);

/**
 * Joint-State UC Composition: compose multiple sessions sharing state.
 *
 * Reference: Canetti & Rabin, CRYPTO 2003.
 *
 * @param proofs      Array of per-session composition proofs.
 * @param num_sessions Number of sessions.
 * @param shared_state Whether to use joint state.
 * @param combined    Output: combined proof.
 * @return true if joint-state composition is secure.
 */
bool uc_joint_state_composition(
    const UC_CompositionProof *proofs,
    uint32_t num_sessions,
    bool shared_state,
    UC_CompositionProof *combined);

/**
 * Iterate over all nodes in a composition graph and verify
 * that their composition is secure.
 *
 * @param graph    Composition graph.
 * @param proofs   Array of per-node proofs (indexed by node_id).
 * @param combined Output: combined proof.
 * @return true if the full composition is secure.
 */
bool uc_composition_verify_graph(const UC_CompositionGraph *graph,
                                  const UC_CompositionProof *proofs,
                                  UC_CompositionProof *combined);

/**
 * Serialize a composition graph for storage or transmission.
 *
 * @param graph   Composition graph.
 * @param buf     Output buffer.
 * @param buflen  Buffer length.
 * @return Number of bytes written.
 */
size_t uc_composition_serialize(const UC_CompositionGraph *graph,
                                 uint8_t *buf, size_t buflen);

/**
 * Deserialize a composition graph.
 *
 * @param graph   Output graph.
 * @param buf     Input buffer.
 * @param buflen  Buffer length.
 * @return true if successful.
 */
bool uc_composition_deserialize(UC_CompositionGraph *graph,
                                 const uint8_t *buf, size_t buflen);

/**
 * Print a human-readable representation of the composition graph.
 *
 * @param graph  Composition graph.
 */
void uc_composition_debug_print(const UC_CompositionGraph *graph);

#endif /* UC_COMPOSITION_H */