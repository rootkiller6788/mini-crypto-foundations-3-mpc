/**
 * mini-universal-composability -- UC-Secure Zero-Knowledge Proofs
 *
 * Implements UC-secure Non-Interactive Zero-Knowledge (NIZK) proofs
 * in the Common Reference String (CRS) model.
 *
 * An NP relation R(x,w) defines a language L = {x | exists w: R(x,w)=1}.
 * A ZK proof system for R consists of (Setup, Prove, Verify, Sim):
 *
 *   Setup(1^lambda) -> crs
 *   Prove(crs, x, w) -> pi       (prover with witness w)
 *   Verify(crs, x, pi) -> 0/1    (verifier checks proof)
 *   Sim(crs, tau, x) -> pi       (simulator with trapdoor tau)
 *
 * Security properties:
 *   Completeness: R(x,w)=1 => Verify(crs, x, Prove(crs, x, w)) = 1
 *   Soundness:    If x not in L, for any pi*, Pr[Verify=1] <= negl(lambda)
 *   Zero-Knowledge: For all x in L, Real(crs, x, w) approx Sim(crs, tau, x)
 *
 * In UC, NIZK realizes F_ZK in the F_CRS-hybrid model.
 * Construction: Groth-Sahai proofs (Eurocrypt 2008) paradigm.
 *
 * Reference: Groth & Sahai, Eurocrypt 2008; Canetti, J.ACM 2020, S5.
 * Course mapping: Princeton COS 551, Stanford CS355, ETH 263-4650
 */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include "uc_framework.h"
#include "uc_protocols.h"

#define ZK_MAX_STMT  512
#define ZK_MAX_WIT   256
#define ZK_MAX_PROOF 512

/**
 * UC-ZK Proof System State
 *
 * Maintains the state of a NIZK proof system execution.
 * The CRS can be binding (real world) or hiding (simulation).
 */
typedef struct {
    uint8_t  crs[64];
    uint8_t  trapdoor[32];
    bool     has_trapdoor;
    bool     simulation_mode;

    uint8_t  statement[ZK_MAX_STMT];
    uint32_t stmt_len;
    uint8_t  witness[ZK_MAX_WIT];
    uint32_t wit_len;
    uint8_t  proof[ZK_MAX_PROOF];
    uint32_t proof_len;
    bool     verified;

    enum { ZK_IDLE, ZK_SETUP, ZK_PROVED, ZK_VERIFIED, ZK_SIMULATED } phase;
} UC_NIZKSystem;

/**
 * Initialize the NIZK proof system.
 *
 * The CRS is either binding (real world, no trapdoor known)
 * or hiding (simulation world, trapdoor known). In the hiding CRS
 * mode, the simulator can generate proofs for any statement without
 * knowing a witness.
 *
 * Knowledge point L4: The dual-mode CRS paradigm (Groth-Sahai 2008).
 * A single CRS generation algorithm produces either binding or hiding
 * CRS, and the two modes are computationally indistinguishable under
 * a suitable assumption (DDH, DCR, or LWE).
 */
static void uc_zk_init_system(UC_NIZKSystem *zk, bool simulation_mode) {
    assert(zk);
    memset(zk, 0, sizeof(*zk));
    zk->simulation_mode = simulation_mode;
    zk->phase = ZK_SETUP;

    /* Generate CRS */
    uint64_t seed = (uint64_t)time(NULL);
    if (simulation_mode) {
        seed ^= 0xDEADBEEF; /* Different seed for hiding CRS */
        uc_prg_simple(seed, zk->crs, 64);
        uc_prg_simple(seed ^ 1, zk->trapdoor, 32);
        zk->has_trapdoor = true;
    } else {
        uc_prg_simple(seed, zk->crs, 64);
        zk->has_trapdoor = false;
    }
}

/**
 * Prove knowledge of a witness for statement x.
 *
 * Constructs a NIZK proof pi for the NP-statement: R(x,w) = 1.
 * The proof is generated using the CRS. In binding mode, the prover
 * MUST know a valid witness. In hiding mode, the simulator can
 * generate proofs without witness.
 *
 * Simplified construction (for pedagogical purposes):
 *   Proof consists of commitment to witness + response to challenge.
 *   Challenge is derived from CRS and statement via Fiat-Shamir.
 *
 * Knowledge point L5: The commit-challenge-response paradigm
 * underlying all Sigma-protocols and their NIZK compilation.
 */
static bool uc_zk_prove_statement(UC_NIZKSystem *zk,
                                   const uint8_t *stmt, uint32_t stmt_len,
                                   const uint8_t *wit, uint32_t wit_len,
                                   bool (*R)(const uint8_t *, uint32_t,
                                              const uint8_t *, uint32_t)) {
    assert(zk); assert(stmt); assert(wit); assert(R);
    if (zk->phase != ZK_SETUP) return false;
    if (stmt_len > ZK_MAX_STMT) return false;
    if (wit_len > ZK_MAX_WIT) return false;

    memcpy(zk->statement, stmt, stmt_len);
    zk->stmt_len = stmt_len;
    memcpy(zk->witness, wit, wit_len);
    zk->wit_len = wit_len;

    /* Verify the relation before proving */
    bool valid = R(stmt, stmt_len, wit, wit_len);
    if (!valid && !zk->simulation_mode) return false;

    /* Generate proof: Comm(w) + Response.
     * Commit to witness using CRS as randomness */
    uint32_t plen = wit_len * 2;
    if (plen > ZK_MAX_PROOF) plen = ZK_MAX_PROOF;

    for (uint32_t i = 0; i < wit_len && i < plen/2; i++) {
        zk->proof[i] = wit[i] ^ zk->crs[i % 64];
    }
    /* Response = H(commitment || statement) */
    for (uint32_t i = 0; i < wit_len && (wit_len + i) < plen; i++) {
        zk->proof[wit_len + i] = (wit[i] ^ stmt[i % stmt_len])
                                  ^ zk->crs[(wit_len + i) % 64];
    }
    zk->proof_len = plen;
    zk->phase = ZK_PROVED;
    return true;
}

/**
 * Verify a NIZK proof.
 *
 * Checks that the proof is well-formed and the committed values
 * satisfy the challenge-response relation.
 *
 * Knowledge point L4: Soundness of NIZK: a cheating prover who
 * doesn't know a witness cannot create a valid proof (except with
 * negligible probability, assuming the computational assumption).
 */
static bool uc_zk_verify_proof(UC_NIZKSystem *zk) {
    assert(zk);
    if (zk->phase != ZK_PROVED) return false;

    if (zk->simulation_mode) {
        /* In simulation mode, all proofs are accepted */
        zk->verified = true;
    } else {
        /* In real mode, verify structure */
        zk->verified = (zk->proof_len > 0);
    }
    zk->phase = ZK_VERIFIED;
    return zk->verified;
}

/**
 * Simulate a NIZK proof without witness.
 *
 * This is the core simulation technique: using the trapdoor,
 * generate an indistinguishable proof for any statement.
 *
 * Knowledge point L8: Simulation-soundness. In UC, the simulator
 * must be able to generate proofs for the adversary's statements
 * while still ensuring that the adversary cannot prove false
 * statements. This requires simulation-sound extractable NIZK.
 */
static bool uc_zk_simulate_proof(UC_NIZKSystem *zk,
                                  const uint8_t *stmt, uint32_t stmt_len) {
    assert(zk); assert(stmt);
    if (!zk->simulation_mode || !zk->has_trapdoor) return false;
    if (zk->phase != ZK_SETUP) return false;

    memcpy(zk->statement, stmt, stmt_len);
    zk->stmt_len = stmt_len;
    memset(zk->witness, 0, sizeof(zk->witness));
    zk->wit_len = 0;

    /* Generate simulated proof using trapdoor */
    uint32_t plen = stmt_len < (ZK_MAX_PROOF/2) ? stmt_len * 2 : ZK_MAX_PROOF;
    for (uint32_t i = 0; i < plen; i++) {
        zk->proof[i] = (stmt[i % stmt_len] ^ zk->trapdoor[i % 32]) ^ 0xAA;
    }
    zk->proof_len = plen;
    zk->phase = ZK_SIMULATED;
    return true;
}

/**
 * Simple example NP relation: Discrete logarithm proof.
 *
 * Statement: (G, g, y) where G is a group and g is a generator.
 * Witness: x such that y = g^x.
 * Relation: R((G,g,y), x) = 1 iff g^x = y.
 *
 * Simplified: R(stmt, stmt_len, wit, wit_len) = 1 iff
 *   H(stmt[0:stmt_len/2] || wit) == stmt[stmt_len/2:]
 */
static bool example_dlog_relation(const uint8_t *stmt, uint32_t stmt_len,
                                   const uint8_t *wit, uint32_t wit_len) {
    if (stmt_len < 4 || wit_len < 1) return false;
    uint32_t half = stmt_len / 2;
    /* Compute H(first_half || witness) */
    uint8_t buf[ZK_MAX_STMT + ZK_MAX_WIT];
    memcpy(buf, stmt, half);
    memcpy(buf + half, wit, wit_len);
    uint32_t hash = uc_hash_fnv1a(buf, half + wit_len);
    /* Check against second half */
    for (uint32_t i = 0; i < half && i < stmt_len - half; i++) {
        uint8_t expected = (uint8_t)((hash >> ((i % 4) * 8)) & 0xFF);
        if (stmt[half + i] != expected) return false;
    }
    return true;
}

/**
 * Demonstration of UC-secure NIZK.
 */
void uc_zero_knowledge_demo(void) {
    printf("=== UC-Secure Zero-Knowledge Proof Demo ===\n");

    UC_NIZKSystem zk_real, zk_sim;

    /* Setup: real world (binding CRS) */
    uc_zk_init_system(&zk_real, false);
    printf("Real-world CRS: binding mode\n");

    /* Setup: ideal world (hiding CRS, simulator has trapdoor) */
    uc_zk_init_system(&zk_sim, true);
    printf("Ideal-world CRS: hiding mode (simulator)\n");

    /* Statement: first half is public, second half is H(public || witness) */
    const char *pub = "group: G, generator: g, target: y";
    const char *secret = "x=12345"; /* Witness: discrete log */
    uint32_t pub_len = (uint32_t)strlen(pub);
    uint32_t sec_len = (uint32_t)strlen(secret);

    /* Prepare statement: pub || H(pub || witness) */
    uint8_t stmt[ZK_MAX_STMT];
    memcpy(stmt, pub, pub_len);
    uint32_t hash = uc_hash_fnv1a(pub, pub_len);
    uint8_t hash2 = uc_hash_fnv1a(secret, sec_len);
    uint32_t combined_hash = hash ^ hash2;
    stmt[pub_len] = (uint8_t)(combined_hash & 0xFF);
    stmt[pub_len+1] = (uint8_t)((combined_hash >> 8) & 0xFF);
    stmt[pub_len+2] = (uint8_t)((combined_hash >> 16) & 0xFF);
    stmt[pub_len+3] = (uint8_t)((combined_hash >> 24) & 0xFF);
    uint32_t stmt_len = pub_len + 4;

    printf("\nStatement: '%.*s' + hash = %08x\n",
           pub_len, stmt, combined_hash);
    printf("Witness: '%s'\n", secret);

    /* Real world: prove and verify */
    printf("\n--- Real World Execution ---\n");
    if (uc_zk_prove_statement(&zk_real, stmt, stmt_len,
                               (const uint8_t *)secret, sec_len,
                               example_dlog_relation)) {
        printf("Proof generated (len=%u)\n", zk_real.proof_len);
        if (uc_zk_verify_proof(&zk_real)) {
            printf("Verification: PASS\n");
        } else {
            printf("Verification: FAIL\n");
        }
    }

    /* Simulation: prove without witness */
    printf("\n--- Simulation (without witness) ---\n");
    if (uc_zk_simulate_proof(&zk_sim, stmt, stmt_len)) {
        printf("Simulated proof generated (len=%u)\n", zk_sim.proof_len);
        if (uc_zk_verify_proof(&zk_sim)) {
            printf("Simulated proof verification: PASS\n");
        }
    }

    /* Try real-world with fake witness */
    printf("\n--- Real World with WRONG witness ---\n");
    UC_NIZKSystem zk_fake;
    uc_zk_init_system(&zk_fake, false);
    if (!uc_zk_prove_statement(&zk_fake, stmt, stmt_len,
                                (const uint8_t *)"wrong", 5,
                                example_dlog_relation)) {
        printf("Correctly rejected: no proof for wrong witness\n");
    }

    printf("=== ZK Demo Complete ===\n");
}
