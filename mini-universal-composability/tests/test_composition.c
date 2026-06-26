/**
 * test_composition.c -- Tests for UC composition theorem
 */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include "../include/uc_framework.h"
#include "../include/uc_composition.h"

static int passed = 0, run = 0;
#define T(n) do { run++; printf("  %s ... ", n); } while(0)
#define P() do { passed++; printf("PASS\n"); } while(0)

static void test_graph_init(void) {
    T("graph_init");
    UC_CompositionGraph g;
    UC_SessionID sid;
    uc_sid_create(&sid, (const uint8_t*)"root", 4, 0);
    uc_composition_graph_init(&g, UC_COMPOSE_UNIVERSAL, sid);

    assert(g.node_count == 1);
    assert(g.root_id == 0);
    assert(g.nodes[0].depth == 0);
    assert(uc_composition_is_acyclic(&g));
    P();
}

static void test_add_node(void) {
    T("add_node");
    UC_CompositionGraph g;
    UC_SessionID root_sid, child_sid;
    uc_sid_create(&root_sid, (const uint8_t*)"root", 4, 0);
    uc_sid_create(&child_sid, (const uint8_t*)"child", 5, 0);
    uc_composition_graph_init(&g, UC_COMPOSE_NESTED, root_sid);

    uint32_t cid = uc_composition_add_node(&g, 0, UC_IDEAL_OT, child_sid);
    assert(cid == 1);
    assert(g.node_count == 2);
    assert(g.nodes[0].child_count == 1);
    assert(g.nodes[0].child_ids[0] == 1);
    assert(g.nodes[1].functionality == UC_IDEAL_OT);
    assert(uc_composition_is_acyclic(&g));
    P();
}

static void test_depth_computation(void) {
    T("depth_computation");
    UC_CompositionGraph g;
    UC_SessionID s0, s1, s2;
    uc_sid_create(&s0, (const uint8_t*)"s0", 2, 0);
    uc_sid_create(&s1, (const uint8_t*)"s1", 2, 1);
    uc_sid_create(&s2, (const uint8_t*)"s2", 2, 2);
    uc_composition_graph_init(&g, UC_COMPOSE_NESTED, s0);

    uint32_t c1 = uc_composition_add_node(&g, 0, UC_IDEAL_COM, s1);
    uint32_t c2 = uc_composition_add_node(&g, c1, UC_IDEAL_ZK, s2);
    uc_composition_compute_depths(&g);

    assert(g.nodes[c1].depth == 1);
    assert(g.nodes[c2].depth == 2);
    assert(uc_composition_is_acyclic(&g));
    P();
}

static void test_composition_bounds(void) {
    T("composition_bounds");
    UC_CompositionBounds b;
    uc_composition_bounds_init(&b);
    assert(b.component_count == 0);

    uc_composition_bounds_add(&b, 1000);
    uc_composition_bounds_add(&b, 2000);
    assert(b.component_count == 2);

    uc_composition_bounds_compute(&b, 128);
    assert(b.total_bound >= 3000);
    assert(b.is_polynomial);
    P();
}

static void test_composition_proof(void) {
    T("composition_proof");
    UC_CompositionProof p;
    uc_composition_proof_init(&p, 0.001);
    assert(p.verdict == UC_COMPOSE_UNVERIFIED);

    uc_composition_proof_add_hybrid(&p, 0.0001);
    uc_composition_proof_add_hybrid(&p, 0.0002);
    uc_composition_proof_conclude(&p);

    assert(p.verdict == UC_COMPOSE_SECURE);
    assert(p.num_hybrids == 2);
    assert(p.total_advantage <= 0.0003 + 1e-9);
    assert(uc_composition_get_verdict(&p) == UC_COMPOSE_SECURE);
    P();
}

static void test_universal_composition_theorem(void) {
    T("universal_composition_theorem");
    UC_CompositionProof rho, pi, combined;
    uc_composition_proof_init(&rho, 1e-4);
    uc_composition_proof_init(&pi, 1e-4);

    uc_composition_proof_add_hybrid(&rho, 1e-5);
    uc_composition_proof_conclude(&rho);

    uc_composition_proof_add_hybrid(&pi, 1e-5);
    uc_composition_proof_conclude(&pi);

    bool result = uc_universal_composition_theorem(&rho, &pi, &combined);
    assert(result);
    assert(combined.verdict == UC_COMPOSE_SECURE);
    P();
}

static void test_hybrid_model(void) {
    T("hybrid_model");
    UC_HybridModel h;
    UC_SessionID sid;
    uc_sid_create(&sid, (const uint8_t*)"hybrid", 6, 0);
    uc_hybrid_init(&h, UC_IDEAL_CRS, sid);

    assert(h.call_count == 0);
    assert(!h.is_replaced);

    uc_hybrid_call(&h);
    uc_hybrid_call(&h);
    assert(h.call_count == 2);
    assert(!uc_hybrid_is_saturated(&h));

    uc_hybrid_replace(&h);
    assert(h.is_replaced);
    P();
}

int main(void) {
    printf("=== UC Composition Theorem Tests ===\n");
    uc_framework_init(128, 40);
    test_graph_init();
    test_add_node();
    test_depth_computation();
    test_composition_bounds();
    test_composition_proof();
    test_universal_composition_theorem();
    test_hybrid_model();
    uc_framework_cleanup();
    printf("=== %d/%d passed ===\n", passed, run);
    return (passed == run) ? 0 : 1;
}
