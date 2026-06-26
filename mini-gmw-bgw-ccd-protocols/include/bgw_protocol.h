/*
 * bgw_protocol.h -- BGW Protocol (Ben-Or, Goldwasser, Wigderson, STOC 1988)
 *
 * L1 Definition:
 *   The BGW protocol is a general MPC protocol for arithmetic circuits
 *   over a finite field GF(p), secure with honest majority.
 *   - Semi-honest security: t < n/2 (any minority)
 *   - Malicious security: t < n/3 (less than one third)
 *   Uses Shamir secret sharing and degree reduction for multiplication.
 *
 * L2 Core Concepts:
 *   - Input sharing: each party Shamir-shares its input with threshold t
 *   - Addition gates: local addition of shares (FREE, linearity)
 *   - Scalar multiplication: local (FREE, linearity)
 *   - Multiplication gates: share multiplication produces degree 2t,
 *     requiring degree reduction back to degree t.
 *   - Output: parties send shares to recipients who reconstruct
 *
 * L3 Mathematical Structures:
 *   - Shamir sharing: f(x) = s + a_1*x + ... + a_t*x^t
 *   - Multiplication: (f*g)(x) has degree 2t (double the threshold)
 *   - Degree reduction: reduce from degree 2t to degree t while preserving f(0)*g(0)
 *   - Re-sharing (BGW degree reduction):
 *       1. Each party shares its product share using a fresh degree-t polynomial
 *       2. Parties compute linear combination to get degree-t result
 *     Requires 2t+1 <= n for honest parties to determine the polynomial.
 *
 * L4 Theorem (BGW Semi-Honest Security):
 *   If t < n/2, the BGW protocol securely computes any arithmetic circuit
 *   over GF(p) with perfect (information-theoretic) security against
 *   semi-honest adversaries.
 *
 * L4 Theorem (BGW Malicious Security):
 *   If t < n/3, with verifiable secret sharing, the BGW protocol achieves
 *   perfect security against malicious adversaries.
 *
 * L5 Algorithm -- BGW Multiplication with Degree Reduction:
 *   Given: [a] and [b] shared with degree-t polynomials A(x), B(x).
 *   Goal: [a*b] shared with degree-t polynomial C(x) where C(0) = A(0)*B(0).
 *
 *   1. Each party i locally computes h_i = A(i) * B(i) mod p.
 *      The values {h_i} lie on a polynomial H(x) = A(x)*B(x) of degree 2t.
 *      H(0) = a*b, but degree is 2t (too high).
 *
 *   2. Each party i shares h_i using a fresh degree-t polynomial H_i(x)
 *      with H_i(0) = h_i. Party j receives H_i(j).
 *
 *   3. Parties compute: C(j) = Sum_{i=1}^n lambda_i * H_i(j)
 *      where lambda_i are Lagrange coefficients for evaluation at 0.
 *      C(x) has degree t and C(0) = a*b.
 *      Correctness relies on 2t+1 <= n (ensured by t < n/2).
 *
 *   Complexity: O(n^2) communication per multiplication.
 *   With packed sharing: O(n) amortized.
 *
 * Reference:
 *   Ben-Or, Goldwasser, Wigderson, "Completeness Theorems for
 *   Non-Cryptographic Fault-Tolerant Distributed Computation",
 *   STOC 1988, pp. 1-10
 *   Cramer, Damgard, Nielsen Ch.5-6
 */

#ifndef BGW_PROTOCOL_H
#define BGW_PROTOCOL_H

#include "mpc_common.h"
#include "secret_sharing.h"

/* ---- BGW Protocol State ---- */
typedef struct {
    MPCSecurityParams   params;
    MPCCircuit*         circuit;         /* arithmetic circuit */
    ShamirSharing**     wire_shares;     /* wire_shares[w] for each wire */
    FieldElem*          plain_wires;     /* for verification: plaintext values */
    int                 current_gate;
    MPCStats            stats;
} BGWProtocol;

/* ---- BGW Share of a Wire ----
 * Each wire w holds a degree-t Shamir sharing of its value.
 */

typedef struct {
    int         wire_id;
    FieldElem*  shares;       /* shares[i] = party i's share */
    int         degree;       /* current degree of sharing */
} BGWWireShare;

/* ---- BGW Protocol API ---- */

/* Initialize BGW protocol */
BGWProtocol* bgw_init(const MPCCircuit* circuit,
                      const MPCSecurityParams* params);

/* Party shares its arithmetic input */
int bgw_share_input(BGWProtocol* bp, int party_id,
                    const FieldElem* inputs, int n_inputs);

/* Evaluate the entire circuit */
int bgw_evaluate_circuit(BGWProtocol* bp);

/* ---- Gate-level operations ---- */

/* Addition gate: local share addition (FREE) */
int bgw_eval_add_gate(BGWProtocol* bp, int gate_id);

/* Scalar multiplication gate: local (FREE) */
int bgw_eval_scalar_gate(BGWProtocol* bp, int gate_id);

/* Multiplication gate: requires degree reduction */
int bgw_eval_mult_gate(BGWProtocol* bp, int gate_id);

/* ---- BGW Degree Reduction (core subroutine) ----
 * Input: shares of a product H(i) = A(i)*B(i) on degree-2t polynomial
 * Output: shares of H(0) on degree-t polynomial
 *
 * Algorithm:
 *   1. Each party i: create degree-t sharing of H(i)
 *   2. Lagrange-combine the re-sharings to get degree-t result
 *
 * Precondition: 2t + 1 <= n (honest majority t < n/2)
 */

int bgw_degree_reduce(BGWProtocol* bp, int wire_id,
                      const FieldElem* product_shares);

/* Create re-sharing of a value (for degree reduction step 1) */
ShamirSharing** bgw_reshare(const FieldElem* values, int n, int threshold);

/* Lagrange-combine re-sharings (for degree reduction step 2) */
void bgw_lagrange_combine(FieldElem* result_shares,
                          ShamirSharing** resharings, int n, int threshold);

/* ---- BGW Output Reconstruction ---- */

/* Reconstruct outputs: all parties send shares, recipient interpolates */
int bgw_reconstruct_output(BGWProtocol* bp, FieldElem* outputs, int n_outputs);

/* Reconstruct a single shared value */
FieldElem bgw_reconstruct_value(const FieldElem* shares, int n_parties,
                                 int threshold);

/* ---- Verification & Analysis ---- */

/* Verify protocol correctness against plaintext evaluation */
int bgw_verify(const BGWProtocol* bp, const FieldElem* plain_inputs);

/* Simulate the view of a corrupted party */
int bgw_simulate_view(const BGWProtocol* bp, int corrupted_party);

/* Communication complexity */
int64_t bgw_communication_complexity(const BGWProtocol* bp);

/* Print protocol summary */
void bgw_print_summary(const BGWProtocol* bp);

/* Free protocol resources */
void bgw_free(BGWProtocol* bp);

/* ---- BGW with Malicious Security (t < n/3) ----
 * Extensions for robustness against active adversaries:
 *   - Verifiable Secret Sharing (VSS) for input commitment
 *   - Error correction on degree-2t polynomials (Berlekamp-Welch)
 */

typedef struct {
    BGWProtocol*        base;
    int                 use_vss;           /* enable verifiable secret sharing */
    int                 use_error_correct; /* enable Berlekamp-Welch decoding */
} BGWMaliciousProtocol;

BGWMaliciousProtocol* bgw_malicious_init(const MPCCircuit* circuit,
                                          const MPCSecurityParams* params);
int bgw_malicious_evaluate(BGWMaliciousProtocol* bmp);
void bgw_malicious_free(BGWMaliciousProtocol* bmp);

#endif /* BGW_PROTOCOL_H */
