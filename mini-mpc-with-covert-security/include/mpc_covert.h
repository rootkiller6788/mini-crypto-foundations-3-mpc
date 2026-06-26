/*
 * mpc_covert.h — Covert-Secure Multi-Party Computation Framework
 *
 * L1 Definitions:
 *   - Covert Security (Aumann-Lindell 2007): Adversary may cheat, but
 *     is detected with probability ε > 0 if they deviate from protocol.
 *   - Ideal-World / Real-World simulation paradigm
 *   - Deterrence factor: probability of catching cheating
 *   - Covert adversaries: rational actors who won't cheat if caught
 *
 * L2 Core Concepts:
 *   - Semi-honest (passive): adversary follows protocol, tries to learn extra
 *   - Malicious (active): adversary can arbitrarily deviate
 *   - Covert: adversary can cheat but is caught with known probability ε
 *   - MPC protocol: n parties compute f(x_1,...,x_n) revealing only output
 *
 * L4 Fundamental Theorems:
 *   Aumann-Lindell Covert Security Theorem:
 *     There exist 2PC protocols that are covert-secure with deterrence
 *     factor ε = 1/|C| for a cut-and-choose of C circuits.
 *
 * Reference:
 *   Aumann & Lindell, "Security Against Covert Adversaries", TCC 2007
 *   Lindell & Pinkas, "Secure Two-Party Computation via Cut-and-Choose
 *     Oblivious Transfer", JoC 2011
 *
 * Courses: Princeton COS 522, CMU 15-455/855, Stanford CS355, MIT 6.876
 */

#ifndef MPC_COVERT_H
#define MPC_COVERT_H

#include <stdlib.h>
#include <stdint.h>
#include <string.h>

/* ── Security Levels ─────────────────────────────────────────── */
typedef enum {
    MPC_SECURITY_SEMI_HONEST  = 0,  /* passive adversary */
    MPC_SECURITY_COVERT       = 1,  /* Aumann-Lindell model, ε = 1/|C| */
    MPC_SECURITY_MALICIOUS    = 2,  /* full active security */
} MPC_SecurityLevel;

/* ── Protocol Roles ───────────────────────────────────────────── */
typedef enum {
    MPC_ROLE_GARBLER   = 0,  /* constructs garbled circuit */
    MPC_ROLE_EVALUATOR = 1,  /* evaluates garbled circuit */
    MPC_ROLE_DEALER    = 2,  /* distributes shares */
    MPC_ROLE_VERIFIER  = 3,  /* checks correctness */
} MPC_Role;

/* ── Covert Adversary Model ──────────────────────────────────── */
typedef struct {
    MPC_SecurityLevel level;      /* security level */
    double epsilon;               /* detection probability */
    int    is_active;             /* 1 if adversary might cheat */
    int    corrupted_parties;     /* number of corrupted parties */
    int    max_corrupted;         /* bound on corrupted parties */
    int    honest_majority;       /* 1 if > n/2 are honest */
} CovertAdversary;

/* ── MPC Protocol Instance ───────────────────────────────────── */
typedef struct {
    int    n_parties;             /* total number of parties */
    int    party_id;              /* this party's index (0-based) */
    MPC_Role role;                /* this party's role */
    CovertAdversary *adversary;   /* adversary model */
    
    /* Circuit representation being evaluated */
    int    n_inputs;              /* total input wires */
    int    n_outputs;             /* total output wires */
    int    n_gates;               /* total gates */
    int    n_wires;               /* total wires */
    
    /* Secret sharing parameters */
    int    threshold;             /* t in (t,n)-threshold scheme */
    
    /* Detection tracking */
    int    cheater_detected;      /* 1 if cheating was detected */
    int    blame_party;           /* index of blamed party (-1 = none) */
    int    audit_complete;        /* 1 if post-execution audit done */
    
    /* Session identifiers */
    char   session_id[64];        /* unique session ID */
    int    protocol_round;        /* current round number */
} MPC_Protocol;

/* ── Input/Output Representation ──────────────────────────────── */
typedef struct {
    uint8_t *bits;                /* bit array for each input wire */
    int      n_bits;              /* number of bits */
    int      owner_id;            /* which party owns this input */
} MPC_Input;

typedef struct {
    uint8_t *bits;                /* bit array for each output wire */
    int      n_bits;              /* number of output bits */
} MPC_Output;

/* ── MPC Protocol API ────────────────────────────────────────── */

/* Initialize protocol instance */
MPC_Protocol* mpc_protocol_create(int n_parties, int party_id,
                                   MPC_SecurityLevel security,
                                   int n_inputs, int n_outputs,
                                   int n_gates, int n_wires);

/* Destroy protocol instance */
void mpc_protocol_free(MPC_Protocol *p);

/* Set adversary parameters */
void mpc_set_adversary(MPC_Protocol *p, int max_corrupted,
                       double epsilon, int honest_majority);

/* Execute the full MPC protocol */
int mpc_execute(MPC_Protocol *p, MPC_Input *inputs, int n_inputs,
                MPC_Output *output);

/* Run post-execution audit (covert security detection) */
int mpc_audit(MPC_Protocol *p);

/* Get audit result */
int mpc_get_audit_result(const MPC_Protocol *p, int *blame_party);

/* ── Detection Probability ────────────────────────────────────── */

/*
 * Compute theoretical detection probability for cut-and-choose.
 *
 * If garbler cheats in s out of C circuits, and evaluator checks
 * k of them, detection probability is:
 *   ε = 1 - C(C-s, k) / C(C, k)
 *
 * where C(n,k) is the binomial coefficient.
 *
 * For the standard approach (s=1, k=C/2): ε = 1/2
 */
double mpc_detection_probability(int total_circuits, int circuits_checked,
                                  int corrupted_circuits);

/* Compute optimal check count for given total and required epsilon */
int mpc_optimal_check_count(int total_circuits, double epsilon);

/* ── Security Verification ───────────────────────────────────── */

/* Verify that protocol parameters meet security requirements */
int mpc_verify_security_params(const MPC_Protocol *p);

/* Check if blame assignment is correct given audit trail */
int mpc_verify_blame(const MPC_Protocol *p, int accused_party);

/* ── Secure Computation Sub-protocols ──────────────────────────── */

/*
 * Generate a Beaver multiplication triple (a, b, c = a AND b)
 * for GMW-style secure AND computation.
 *
 * L5 Algorithm: Beaver triple generation (Beaver, CRYPTO 1991).
 * In real MPC, this uses OT or homomorphic encryption in the offline phase.
 */
int mpc_beaver_triple_generate(int triple_out[3]);

/*
 * Compute secure AND using a pre-shared Beaver triple.
 *
 * Parameters:
 *   share_x     — party's share of x (0 or 1)
 *   share_y     — party's share of y (0 or 1)
 *   triple      — [a_i, b_i, c_i] = this party's shares of the triple
 *   share_z_out — output share of x AND y
 */
int mpc_beaver_and(int share_x, int share_y,
                   const int triple[3], int *share_z_out);

/*
 * Secure comparison of two integers (Yao's Millionaires Problem).
 *
 * L6 Canonical Problem: the original motivating example for MPC.
 *
 * Parameters:
 *   p          — protocol instance
 *   a_value    — party A's secret value
 *   b_value    — party B's secret value
 *   n_bits     — bit width of comparison (max 64)
 *   a_smaller  — output: 1 if a < b, 0 otherwise
 */
int mpc_secure_compare(MPC_Protocol *p,
                       long long a_value, long long b_value,
                       int n_bits, int *a_smaller);

/*
 * Secure set intersection cardinality.
 *
 * L7 Application: Privacy-preserving data mining.
 *
 * Two parties each hold a private set; they learn only the
 * size of the intersection, not the actual elements.
 */
int mpc_secure_set_intersection_size(MPC_Protocol *p,
                                      const long long *set_a, int n_a,
                                      const long long *set_b, int n_b,
                                      int *intersection);

/*
 * Check if deterrence factor ε is sufficient given the economic
 * gain from cheating and penalty if caught.
 *
 * L4 Application: Rational adversary analysis in covert security model.
 */
int mpc_is_eps_sufficient_for_deterrence(double epsilon,
                                          double gain_from_cheating,
                                          double penalty_if_caught);

/*
 * Compute minimum ε needed to deter a rational adversary.
 */
double mpc_required_epsilon(double gain_from_cheating, double penalty_if_caught);

/*
 * Serialize/deserialize MPC_Input for wire transmission.
 */
int mpc_serialize_input(const MPC_Input *input, uint8_t *buffer, int *buf_len);
int mpc_deserialize_input(const uint8_t *buffer, int buf_len, MPC_Input *input);

/* ── Convenience ──────────────────────────────────────────────── */
void mpc_print_protocol_info(const MPC_Protocol *p);
void mpc_print_audit_report(const MPC_Protocol *p);
const char* mpc_security_level_name(MPC_SecurityLevel level);
const char* mpc_role_name(MPC_Role role);

#endif /* MPC_COVERT_H */
