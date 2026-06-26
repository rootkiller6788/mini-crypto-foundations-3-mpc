/**
 * mini-universal-composability -- UC Composition Theorem Implementation
 *
 * Implements the Universal Composition Theorem (Canetti 2001):
 * If rho UC-emulates G, and pi UC-emulates F in the G-hybrid model,
 * then pi^{G/rho} UC-emulates F.
 *
 * This enables modular protocol design: replace ideal functionalities
 * with their secure realizations while preserving security.
 *
 * Key concepts:
 *   - Composition graph: DAG representing subroutine relationships
 *   - Hybrid argument: replace components one at a time
 *   - Joint-state composition (JUC): share state across sessions
 *   - Generalized UC (GUC): global setup assumptions
 *   - Poly-time preservation: composition of PPT protocols is PPT
 *
 * Reference: Canetti, J.ACM 2020, S7; Canetti & Rabin, CRYPTO 2003.
 * Course mapping: Princeton COS 551, Stanford CS355, ETH 263-4650
 */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include "uc_framework.h"
#include "uc_itm.h"
#include "uc_ideal.h"
#include "uc_simulator.h"
#include "uc_composition.h"

/* ---- L1: Composition graph ---- */
void uc_composition_graph_init(UC_CompositionGraph *graph,
                                UC_CompositionMode mode,
                                UC_SessionID root_sid) {
    assert(graph != NULL);
    memset(graph, 0, sizeof(*graph));
    graph->mode = mode;
    graph->node_count = 0;
    graph->root_id = 0;

    /* Create root node */
    memset(&graph->nodes[0], 0, sizeof(UC_ProtocolNode));
    graph->nodes[0].node_id = 0;
    graph->nodes[0].session = root_sid;
    graph->nodes[0].depth = 0;
    graph->nodes[0].is_realized = false;
    graph->node_count = 1;
    graph->root_id = 0;
}

uint32_t uc_composition_add_node(UC_CompositionGraph *graph,
                                  uint32_t parent_id,
                                  UC_IdealType func,
                                  UC_SessionID sid) {
    assert(graph != NULL);
    if (parent_id >= graph->node_count) return UINT32_MAX;
    if (graph->node_count >= (UC_MAX_SUB_SESSIONS * 8)) return UINT32_MAX;

    uint32_t new_id = graph->node_count;
    UC_ProtocolNode *parent = &graph->nodes[parent_id];
    UC_ProtocolNode *child = &graph->nodes[new_id];

    if (parent->child_count >= UC_MAX_SUB_SESSIONS) return UINT32_MAX;

    memset(child, 0, sizeof(UC_ProtocolNode));
    child->node_id = new_id;
    child->session = sid;
    child->functionality = func;
    child->depth = parent->depth + 1;
    child->parent_count = 1;
    child->parent_ids[0] = parent_id;
    child->is_realized = false;

    parent->child_ids[parent->child_count++] = new_id;
    graph->node_count++;

    return new_id;
}

void uc_composition_compute_depths(UC_CompositionGraph *graph) {
    assert(graph != NULL);

    /* BFS over the DAG */
    for (uint32_t i = 0; i < graph->node_count; i++) {
        UC_ProtocolNode *n = &graph->nodes[i];
        if (n->parent_count > 0) {
            uint32_t max_parent_depth = 0;
            for (uint32_t j = 0; j < n->parent_count; j++) {
                uint32_t pd = graph->nodes[n->parent_ids[j]].depth;
                if (pd > max_parent_depth) max_parent_depth = pd;
            }
            n->depth = max_parent_depth + 1;
        }
    }
}

/* ---- L3: Cycle detection (DFS) ---- */
static bool dfs_has_cycle(const UC_CompositionGraph *graph,
                           uint32_t node_id, uint8_t *visited,
                           uint8_t *in_stack) {
    if (in_stack[node_id]) return true;
    if (visited[node_id]) return false;

    visited[node_id] = 1;
    in_stack[node_id] = 1;

    const UC_ProtocolNode *n = &graph->nodes[node_id];
    for (uint32_t i = 0; i < n->child_count; i++) {
        if (dfs_has_cycle(graph, n->child_ids[i], visited, in_stack))
            return true;
    }

    in_stack[node_id] = 0;
    return false;
}

bool uc_composition_is_acyclic(const UC_CompositionGraph *graph) {
    assert(graph != NULL);
    if (graph->node_count == 0) return true;

    uint8_t visited[UC_MAX_SUB_SESSIONS * 8];
    uint8_t in_stack[UC_MAX_SUB_SESSIONS * 8];
    memset(visited, 0, sizeof(visited));
    memset(in_stack, 0, sizeof(in_stack));

    for (uint32_t i = 0; i < graph->node_count; i++) {
        if (!visited[i]) {
            if (dfs_has_cycle(graph, i, visited, in_stack))
                return false;
        }
    }
    return true;
}

/* ---- L2: Composition bounds ---- */
void uc_composition_bounds_init(UC_CompositionBounds *bounds) {
    assert(bounds != NULL);
    memset(bounds, 0, sizeof(*bounds));
    bounds->is_polynomial = true;
}

void uc_composition_bounds_add(UC_CompositionBounds *bounds,
                                uint64_t component_bound) {
    assert(bounds != NULL);
    if (bounds->component_count < UC_MAX_SUB_SESSIONS) {
        bounds->component_bounds[bounds->component_count++] = component_bound;
    }
}

void uc_composition_bounds_compute(UC_CompositionBounds *bounds,
                                    uint32_t lambda) {
    assert(bounds != NULL);

    /* Sum all component bounds */
    bounds->total_bound = 0;
    for (uint32_t i = 0; i < bounds->component_count; i++) {
        /* Overflow-safe add */
        if (bounds->total_bound > UINT64_MAX - bounds->component_bounds[i]) {
            bounds->total_bound = UINT64_MAX;
            break;
        }
        bounds->total_bound += bounds->component_bounds[i];
    }

    /* Add composition overhead: O(lambda^3) for scheduling */
    uint64_t overhead = (uint64_t)lambda * lambda * lambda;
    if (overhead > UINT64_MAX / 10) overhead = UINT64_MAX;
    else overhead *= 10;

    if (bounds->total_bound > UINT64_MAX - overhead) {
        bounds->total_bound = UINT64_MAX;
    } else {
        bounds->total_bound += overhead;
    }
    bounds->overhead = overhead;

    /* Check if still polynomial */
    UC_ComplexityBound cb;
    cb.max_steps = bounds->total_bound;
    bounds->is_polynomial = uc_complexity_is_polynomial(&cb, lambda);
}

/* ---- L4: Composition Proof ---- */
void uc_composition_proof_init(UC_CompositionProof *proof, double threshold) {
    assert(proof != NULL);
    memset(proof, 0, sizeof(*proof));
    proof->verdict = UC_COMPOSE_UNVERIFIED;
    proof->negl_threshold = threshold;
    proof->num_hybrids = 0;
    proof->total_advantage = 0.0;
    proof->proof_complete = false;
}

void uc_composition_proof_add_hybrid(UC_CompositionProof *proof,
                                      double advantage) {
    assert(proof != NULL);
    proof->total_advantage += advantage;
    proof->num_hybrids++;
}

void uc_composition_proof_conclude(UC_CompositionProof *proof) {
    assert(proof != NULL);

    if (proof->total_advantage <= proof->negl_threshold) {
        proof->verdict = UC_COMPOSE_SECURE;
    } else {
        proof->verdict = UC_COMPOSE_INSECURE;
    }
    proof->proof_complete = true;
}

UC_CompositionSecurity uc_composition_get_verdict(
    const UC_CompositionProof *proof) {
    assert(proof != NULL);
    return proof->verdict;
}

/* ---- L1: Hybrid Model ---- */
void uc_hybrid_init(UC_HybridModel *hybrid, UC_IdealType functionality,
                     UC_SessionID sid) {
    assert(hybrid != NULL);
    memset(hybrid, 0, sizeof(*hybrid));
    hybrid->functionality = functionality;
    hybrid->subsession = sid;
    hybrid->call_count = 0;
    hybrid->is_replaced = false;
}

void uc_hybrid_call(UC_HybridModel *hybrid) {
    assert(hybrid != NULL);
    hybrid->call_count++;
}

void uc_hybrid_replace(UC_HybridModel *hybrid) {
    assert(hybrid != NULL);
    hybrid->is_replaced = true;
}

bool uc_hybrid_is_saturated(const UC_HybridModel *hybrid) {
    assert(hybrid != NULL);
    /* Saturated if > 2^20 calls (arbitrary polynomial bound) */
    return hybrid->call_count > 1048576;
}

/* ---- L4: Universal Composition Theorem ----
 *
 * Theorem (Canetti 2001):
 *   If rho UC-emulates G, and pi UC-emulates F in G-hybrid model,
 *   then pi^{G/rho} UC-emulates F.
 *
 * Proof sketch (hybrid argument):
 *   Let H_k be the hybrid where the first k calls to G are replaced
 *   by calls to rho. H_0 = EXEC[pi^G, A, Z] (real)
 *   H_m = EXEC[pi^{G/rho}, A, Z] (composed)
 *
 *   By security of rho, H_k approx H_{k-1}.
 *   By triangle inequality, total advantage <= m * negl(lambda).
 *   Since m = poly(lambda), total <= negl(lambda). QED.
 * ---- */
bool uc_universal_composition_theorem(
    const UC_CompositionProof *proof_rho,
    const UC_CompositionProof *proof_pi,
    UC_CompositionProof *combined) {
    assert(proof_rho != NULL);
    assert(proof_pi != NULL);
    assert(combined != NULL);

    uc_composition_proof_init(combined, proof_rho->negl_threshold);

    /* Total advantage = adv(rho) + adv(pi) + composition overhead */
    double total = proof_rho->total_advantage + proof_pi->total_advantage;
    /* Composition overhead: negligible for poly-many compositions */
    double overhead = combined->negl_threshold * 0.1;
    total += overhead;

    combined->total_advantage = total;
    combined->num_hybrids = proof_rho->num_hybrids + proof_pi->num_hybrids + 1;
    uc_composition_proof_conclude(combined);
    return combined->verdict == UC_COMPOSE_SECURE;
}

/* ---- L8: Joint-State UC Composition ----
 *
 * Theorem (Canetti & Rabin, CRYPTO 2003):
 *   Multiple sessions using the same setup can share state.
 *   If pi UC-emulates F with joint state, then poly-many instances
 *   of pi jointly UC-emulate poly-many instances of F.
 * ---- */
bool uc_joint_state_composition(
    const UC_CompositionProof *proofs,
    uint32_t num_sessions,
    bool shared_state,
    UC_CompositionProof *combined) {
    assert(proofs != NULL || num_sessions == 0);
    assert(combined != NULL);

    uc_composition_proof_init(combined, 1e-6);

    double total = 0.0;
    for (uint32_t i = 0; i < num_sessions; i++) {
        total += proofs[i].total_advantage;
    }

    /* With shared state, advantage multiplies (worst case) */
    if (shared_state && num_sessions > 1) {
        total *= (double)num_sessions;
    }

    combined->total_advantage = total;
    combined->num_hybrids = num_sessions;
    uc_composition_proof_conclude(combined);
    return combined->verdict == UC_COMPOSE_SECURE;
}

/* ---- L7: TLS 1.3 Composition ---- */
void uc_tls13_composition_init(UC_TLS13_Composition *tls,
                                UC_SessionID sid) {
    assert(tls != NULL);
    memset(tls, 0, sizeof(*tls));
    tls->all_secure = false;
}

bool uc_tls13_verify_all(const UC_TLS13_Composition *tls) {
    assert(tls != NULL);
    return tls->all_secure;
}

/* ---- L6: Verify entire composition graph ---- */
bool uc_composition_verify_graph(const UC_CompositionGraph *graph,
                                  const UC_CompositionProof *proofs,
                                  UC_CompositionProof *combined) {
    assert(graph != NULL);
    assert(proofs != NULL);
    assert(combined != NULL);

    uc_composition_proof_init(combined, 1e-6);

    /* Sum advantages of all nodes */
    double total = 0.0;
    for (uint32_t i = 0; i < graph->node_count; i++) {
        total += proofs[i].total_advantage;
    }

    combined->total_advantage = total;
    combined->num_hybrids = graph->node_count;
    uc_composition_proof_conclude(combined);
    return combined->verdict == UC_COMPOSE_SECURE;
}

/* ---- Serialization ---- */
size_t uc_composition_serialize(const UC_CompositionGraph *graph,
                                 uint8_t *buf, size_t buflen) {
    assert(graph != NULL);
    assert(buf != NULL);
    size_t needed = sizeof(UC_CompositionGraph);
    if (buflen < needed) return 0;
    memcpy(buf, graph, needed);
    return needed;
}

bool uc_composition_deserialize(UC_CompositionGraph *graph,
                                 const uint8_t *buf, size_t buflen) {
    assert(graph != NULL);
    assert(buf != NULL);
    size_t needed = sizeof(UC_CompositionGraph);
    if (buflen < needed) return false;
    memcpy(graph, buf, needed);
    return true;
}

/* ---- Debug ---- */
void uc_composition_debug_print(const UC_CompositionGraph *graph) {
    if (!graph) return;
    printf("[COMPOSE] mode=%d nodes=%u root=%u acyclic=%d\n",
           (int)graph->mode, graph->node_count, graph->root_id,
           (int)uc_composition_is_acyclic(graph));
    for (uint32_t i = 0; i < graph->node_count && i < 16; i++) {
        const UC_ProtocolNode *n = &graph->nodes[i];
        printf("  node %u: func=%d depth=%u parents=%u children=%u "
               "realized=%d\n",
               n->node_id, (int)n->functionality, n->depth,
               n->parent_count, n->child_count, (int)n->is_realized);
    }
}
