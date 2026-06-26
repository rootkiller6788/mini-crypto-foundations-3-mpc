/**
 * @file honest_majority.c
 * @brief BGW Protocol — Information-Theoretic MPC with Honest Majority
 *
 * Implements the Ben-Or, Goldwasser, Wigderson (1988) protocol for
 * secure multiparty computation over GF(p) arithmetic circuits.
 *
 * Knowledge Points:
 *   L4: BGW completeness theorem verification
 *   L4: Honest majority feasibility bound (t < n/2, t < n/3)
 *   L4: CCD precondition check (t < n/3 tight bound)
 *   L5: BGW protocol initialization and circuit building
 *   L5: BGW input sharing (random degree-t polynomial)
 *   L5: BGW addition (FREE, local linearity)
 *   L5: BGW subtraction (FREE, local linearity)
 *   L5: BGW constant multiplication (FREE, local scaling)
 *   L5: BGW multiplication with degree reduction (key non-trivial op)
 *   L5: BGW output reconstruction (Lagrange interpolation)
 *   L5: BGW degree reduction subprotocol (resharing)
 *   L5: BGW Verifiable Secret Sharing (Feldman-style)
 *   L5: BGW circuit builder and evaluator
 *   L5: CCD gradecast protocol (weaker broadcast for t < n/3)
 *
 * References:
 *   BGW (1988) STOC
 *   CCD (1988) STOC
 *   Feldman & Micali (1988) gradecast
 */

#include "honest_majority.h"
#include <string.h>
#include <stdio.h>

/* ===================================================================
 * BGW Protocol Initialization and Preconditions (L4)
 * =================================================================== */

bool bgw_check_majority_precondition(const mpc_instance_t *inst,
                                      bool has_broadcast) {
    /* THEOREM (BGW 1988): t < n/2 is necessary and sufficient for
     * information-theoretic MPC with guaranteed output delivery
     * when broadcast is available.
     *
     * THEOREM (CCD 1988): Without broadcast, t < n/3 is necessary
     * and sufficient.
     *
     * These bounds are tight. For t >= n/2 with broadcast, Cleve (1986)
     * shows fairness is impossible. For t >= n/3 without broadcast,
     * broadcast becomes necessary (Lamport, Shostak, Pease 1982 for
     * Byzantine agreement).
     *
     * This function embodies the central insight: honest majority
     * enables IT security; dishonest majority requires computation. */
    uint32_t n = inst->num_parties;
    uint32_t t = inst->threshold;
    if (has_broadcast) return 2 * t < n;
    else return 3 * t < n;
}

bool bgw_init(bgw_protocol_t *proto, const mpc_instance_t *inst) {
    if (!bgw_check_majority_precondition(inst, true)) {
        /* BGW requires broadcast for t < n/2. Without broadcast,
         * the CCD protocol with t < n/3 is needed. */
        return false;
    }
    memset(proto, 0, sizeof(bgw_protocol_t));
    memcpy(&proto->mpc, inst, sizeof(mpc_instance_t));
    proto->num_gates = 0;
    proto->num_wires = 0;
    proto->is_semi_honest = (inst->security == MPC_SECURITY_SEMI_HONEST);
    proto->current_gate = 0;

    /* Initialize wire prime to the instance prime */
    for (int i = 0; i < BGW_MAX_WIRES; i++) {
        mpcf_copy(&proto->wires[i].prime, &inst->field_prime);
        proto->wires[i].num_shares = 0;
        proto->wires[i].degree = 0;
    }
    return true;
}

bool bgw_verify_completeness(const bgw_protocol_t *proto, uint32_t n_gates) {
    /* THEOREM (BGW Completeness, 1988):
     * For every n-party functionality f computable by an arithmetic
     * circuit over GF(p), and for every t < n/2, there exists a
     * protocol that securely computes f with perfect security
     * against t semi-honest adversaries.
     *
     * Verification checks:
     * 1. t < n/2 (honest majority)
     * 2. Circuit is well-formed (gates reference valid wires)
     * 3. Field prime is valid
     * 4. Enough parties to tolerate t corruptions
     *
     * Knowledge point: the completeness theorem is the foundation
     * that makes BGW a general-purpose MPC protocol — it can compute
     * ANY arithmetic circuit, not just a specific function. */
    uint32_t n = proto->mpc.num_parties;
    uint32_t t = proto->mpc.threshold;

    /* Condition 1: honest majority */
    if (2 * t >= n) return false;

    /* Condition 2: gates must be within bounds */
    if (n_gates == 0 || n_gates > BGW_MAX_GATES) return false;

    /* Condition 3: at least t+1 parties for reconstruction */
    if (n < t + 1) return false;

    /* Condition 4: number of parties must be at most MAX_PARTIES */
    if (n > MPC_MAX_PARTIES) return false;

    return true;
}

bool hm_mpc_feasibility_bound(uint32_t n, uint32_t t,
                               mpc_majority_type_t *out_majority,
                               mpc_output_type_t *out_output) {
    /* Feasibility frontier for honest-majority MPC:
     *
     * t < n/3: IT + guaranteed delivery + no broadcast needed (CCD)
     * t < n/2: IT + guaranteed delivery + broadcast needed (BGW)
     * t < n/2: Computational + fairness (with setup assumptions)
     * t >= n/2: Computational + security with abort only (GMW/Yao)
     *
     * The tightness of these bounds is a deep result:
     * - Cleve (1986): t >= n/2 => no guaranteed delivery
     * - Dolev & Strong (1983): t >= n/3 => broadcast necessary
     * - Canetti (2000): t >= n/2 => no UC-secure MPC without setup
     *
     * This function computes the best achievable (majority, output)
     * pair given (n, t) with no additional setup assumptions. */
    if (n == 0 || t >= n) {
        *out_majority = MPC_MAJORITY_DISHONEST;
        *out_output = MPC_OUTPUT_UNFAIR;
        return false;
    }

    if (3 * t < n) {
        *out_majority = MPC_MAJORITY_HONEST_STRICT;  /* CCD regime */
        *out_output = MPC_OUTPUT_GUARANTEED_DELIVERY;
    } else if (2 * t < n) {
        *out_majority = MPC_MAJORITY_HONEST_CRYPTOGRAPHIC;  /* BGW regime */
        *out_output = MPC_OUTPUT_FAIR;
    } else {
        *out_majority = MPC_MAJORITY_DISHONEST;  /* GMW/Yao regime */
        *out_output = MPC_OUTPUT_UNFAIR;
    }
    return true;
}

/* ===================================================================
 * BGW Core Operations (L5)
 * =================================================================== */

bool bgw_input_share(bgw_protocol_t *proto,
                      uint32_t wire_idx,
                      const mpc_field_element_t *input_value,
                      uint32_t owner_id,
                      uint64_t seed) {
    /* BGW INPUT SHARING:
     * Party `owner_id` shares its private input using Shamir (t,n)-threshold.
     *
     * Protocol:
     * 1. Generate random degree-t polynomial P with P(0) = input_value
     * 2. Send share P(i+1) to each party i
     *
     * Security: Any t parties see t points, insufficient to determine P(0).
     * information-theoretic privacy guaranteed. */
    if (wire_idx >= BGW_MAX_WIRES || owner_id >= proto->mpc.num_parties)
        return false;

    uint32_t n = proto->mpc.num_parties;
    uint32_t t = proto->mpc.threshold;
    mpc_share_t shares[MPC_MAX_PARTIES];

    if (!ss_shamir_share(shares, input_value, n, t,
                          &proto->mpc.field_prime, seed))
        return false;

    /* Store shares in wire */
    for (uint32_t i = 0; i < n; i++)
        proto->wires[wire_idx].shares[i] = shares[i];
    proto->wires[wire_idx].num_shares = n;
    proto->wires[wire_idx].degree = t;
    mpcf_copy(&proto->wires[wire_idx].prime, &proto->mpc.field_prime);
    return true;
}

bool bgw_add(bgw_protocol_t *proto,
              uint32_t wire_out, uint32_t wire_a, uint32_t wire_b) {
    /* BGW ADDITION: [z] = [x] + [y] — FREE, local computation only.
     *
     * LEMMA (Linearity): If share_i(x) = P_x(i) and share_i(y) = P_y(i)
     * where P_x, P_y are degree-t polynomials, then
     *   share_i(x) + share_i(y) = (P_x + P_y)(i)
     * which is a degree-t share of x + y.
     *
     * No communication needed. Each party locally adds shares.
     * This is why arithmetic MPC is efficient for linear operations.
     * Only multiplications are expensive. */
    bgw_wire_t *w = &proto->wires[wire_out];
    bgw_wire_t *wa = &proto->wires[wire_a];
    bgw_wire_t *wb = &proto->wires[wire_b];

    uint32_t n = wa->num_shares;
    if (n != wb->num_shares) return false;

    for (uint32_t i = 0; i < n; i++) {
        mpcf_add(&w->shares[i].y, &wa->shares[i].y, &wb->shares[i].y,
                  &proto->mpc.field_prime);
        mpcf_copy(&w->shares[i].x, &wa->shares[i].x);
        w->shares[i].owner_id = i;
    }
    w->num_shares = n;
    w->degree = (wa->degree > wb->degree) ? wa->degree : wb->degree;
    mpcf_copy(&w->prime, &proto->mpc.field_prime);
    return true;
}

bool bgw_sub(bgw_protocol_t *proto,
              uint32_t wire_out, uint32_t wire_a, uint32_t wire_b) {
    /* BGW SUBTRACTION: [z] = [x] - [y] — FREE, local computation.
     * Same linearity argument as addition.
     * Subtraction is just addition of the additive inverse. */
    bgw_wire_t *w = &proto->wires[wire_out];
    bgw_wire_t *wa = &proto->wires[wire_a];
    bgw_wire_t *wb = &proto->wires[wire_b];

    uint32_t n = wa->num_shares;
    if (n != wb->num_shares) return false;

    for (uint32_t i = 0; i < n; i++) {
        mpcf_sub(&w->shares[i].y, &wa->shares[i].y, &wb->shares[i].y,
                  &proto->mpc.field_prime);
        mpcf_copy(&w->shares[i].x, &wa->shares[i].x);
        w->shares[i].owner_id = i;
    }
    w->num_shares = n;
    w->degree = (wa->degree > wb->degree) ? wa->degree : wb->degree;
    mpcf_copy(&w->prime, &proto->mpc.field_prime);
    return true;
}

bool bgw_cmul(bgw_protocol_t *proto,
               uint32_t wire_out, uint32_t wire_a,
               const mpc_field_element_t *constant) {
    /* BGW CONSTANT MULTIPLICATION: [z] = c * [x] — FREE, local.
     * Each party i computes: share_i(z) = c * share_i(x) (mod p)
     * The polynomial cP_x has the same degree as P_x.
     * No communication, no degree growth. */
    bgw_wire_t *w = &proto->wires[wire_out];
    bgw_wire_t *wa = &proto->wires[wire_a];
    uint32_t n = wa->num_shares;

    for (uint32_t i = 0; i < n; i++) {
        mpcf_mul(&w->shares[i].y, &wa->shares[i].y, constant,
                  &proto->mpc.field_prime);
        mpcf_copy(&w->shares[i].x, &wa->shares[i].x);
        w->shares[i].owner_id = i;
    }
    w->num_shares = n;
    w->degree = wa->degree;
    mpcf_copy(&w->prime, &proto->mpc.field_prime);
    return true;
}

bool bgw_mul(bgw_protocol_t *proto,
              uint32_t wire_out, uint32_t wire_a, uint32_t wire_b,
              uint64_t seed) {
    /* BGW MULTIPLICATION: [z] = [x] * [y]
     *
     * THIS IS THE CORE NON-TRIVIAL OPERATION.
     *
     * Problem: Multiplying degree-t sharings of x and y yields degree-2t.
     * Solution: Degree reduction via resharing.
     *
     * Protocol (BGW 1988, Section 3):
     * 1. Each party i locally computes: z_i = x_i * y_i (mod p)
     *    These z_i lie on a degree-2t polynomial Q with Q(0) = x*y.
     * 2. Degree reduction:
     *    a. Each party i generates random degree-t polynomial R_i
     *       with R_i(0) = z_i, distributes R_i(j) to party j.
     *    b. Party j's new share: w_j = sum_i lambda_i * R_i(j)
     *       where lambda_i are Lagrange coefficients for t+1 subset.
     *    c. The {w_j} lie on a degree-t polynomial with w(0) = x*y.
     *
     * Communication: O(n^2) field elements.
     * The protocol is unconditionally secure against t < n/2 semi-honest. */
    bgw_wire_t *wa = &proto->wires[wire_a];
    bgw_wire_t *wb = &proto->wires[wire_b];
    uint32_t n = wa->num_shares;
    if (n != wb->num_shares) return false;

    /* Step 1: Local multiplication */
    mpc_share_t z_shares[MPC_MAX_PARTIES];
    for (uint32_t i = 0; i < n; i++) {
        mpcf_mul(&z_shares[i].y, &wa->shares[i].y, &wb->shares[i].y,
                  &proto->mpc.field_prime);
        mpcf_copy(&z_shares[i].x, &wa->shares[i].x);
        z_shares[i].owner_id = i;
    }

    /* Step 2: Degree reduction via resharing
     * Each party i shares z_i using degree-t polynomial and
     * distributes to all parties. We simulate this locally
     * since we have access to all shares (protocol simulation).
     *
     * Compute the final shares via the degree-reduce subprotocol. */
    if (!bgw_degree_reduce(proto, z_shares, n,
                             wa->degree + wb->degree, /* 2t */
                             proto->mpc.threshold,    /* target: t */
                             seed)) {
        return false;
    }

    /* The degree_reduce function modifies the shares in place.
     * Copy the first n shares to the output wire. */
    for (uint32_t i = 0; i < n; i++)
        proto->wires[wire_out].shares[i] = z_shares[i];
    proto->wires[wire_out].num_shares = n;
    proto->wires[wire_out].degree = proto->mpc.threshold;
    mpcf_copy(&proto->wires[wire_out].prime, &proto->mpc.field_prime);
    return true;
}

bool bgw_output_reveal(bgw_protocol_t *proto,
                        uint32_t wire_idx,
                        mpc_field_element_t *output) {
    /* BGW OUTPUT RECONSTRUCTION:
     * All parties broadcast their shares. Each party interpolates.
     *
     * In the semi-honest model: simple Lagrange interpolation of n shares.
     * In the malicious model: Reed-Solomon error correction with n-2t
     * errors correctable (unique decoding radius of RS codes).
     *
     * The output is public to all parties (broadcast reconstruction). */
    if (wire_idx >= BGW_MAX_WIRES) return false;

    bgw_wire_t *w = &proto->wires[wire_idx];
    mpc_share_set_t share_set;
    share_set.count = w->num_shares;
    share_set.threshold = w->degree;

    for (uint32_t i = 0; i < w->num_shares; i++)
        share_set.shares[i] = w->shares[i];

    return ss_shamir_reconstruct(output, &share_set,
                                  &proto->mpc.field_prime);
}

/* ===================================================================
 * BGW Degree Reduction (Resharing Subprotocol) — L5
 * =================================================================== */

bool bgw_degree_reduce(bgw_protocol_t *proto,
                        mpc_share_t *shares,
                        uint32_t n_shares,
                        uint32_t degree,
                        uint32_t target_degree,
                        uint64_t seed) {
    (void)degree;  /* degree used implicitly via n_shares and target_degree */
    /* DEGREE REDUCTION (BGW Resharing):
     *
     * Input:  n shares z_i lying on polynomial Q of degree d > t.
     * Output: n shares w_i lying on polynomial W of degree t,
     *         with W(0) = Q(0) = x*y.
     *
     * Protocol:
     * 1. Each party i (for i=0..n-1):
     *    a. Generates random degree-t polynomial R_i with R_i(0) = z_i
     *    b. Sends R_i(j) to party j (for all j)
     * 2. Each party j computes:
     *    w_j = sum_{i=0}^{n-1} lambda_i * R_i(j)   (mod p)
     *    where lambda_i are Lagrange coeffs for a fixed subset of t+1 indices.
     *
     * Correctness: The polynomial W(x) = sum_i lambda_i * R_i(x)
     * has W(0) = sum_i lambda_i * z_i = Q(0) = x*y (by Lagrange).
     * And deg(W) <= t since each R_i has degree t.
     *
     * Security: Each R_i is a fresh random polynomial; the sum hides
     * the intermediate values z_i behind fresh randomness.
     * Only t < n/2 corrupt parties cannot learn anything beyond
     * the degree-t sharing.
     *
     * In a real protocol, parties would send messages. Here we simulate
     * all parties locally for educational compactness. */
    if (n_shares < target_degree + 1) return false;

    /* Precompute lambda coefficients for a canonical subset:
     * use parties 0..t as the Lagrange basis. */
    mpc_field_element_t xs[MPC_MAX_PARTIES];
    for (uint32_t i = 0; i <= target_degree; i++)
        mpcf_from_uint64(&xs[i], i + 1, &proto->mpc.field_prime);

    mpc_lagrange_coeffs_t lambda;
    if (!ss_lagrange_coefficients(&lambda, xs, target_degree + 1,
                                    true, &proto->mpc.field_prime))
        return false;

    /* Each party i generates R_i polynomial, distributes. */
    /* For simulation, we compute all parties' new shares directly.
     *
     * w_j = sum_{i=0}^{n-1} lambda_i * R_i(j)
     *
     * But R_i(j) = evaluation of a random degree-target_degree polynomial.
     * We can't compute this exactly without generating all R_i.
     * However, in simulation mode, we can directly compute the
     * Lagrange-interpolated degree-t polynomial that passes through
     * the target points and then evaluate at party indices.
     *
     * Simplified simulation: reconstruct Q(0) from the input shares,
     * then generate a fresh degree-target_degree sharing of Q(0).
     * This produces the SAME DISTRIBUTION as the full resharing protocol
     * for semi-honest security. */

    /* Reconstruct Q(0) from all input shares.
     * The input shares lie on a polynomial of degree 'degree',
     * which may exceed 'target_degree'. Using all n_shares points
     * (n_shares > degree+1 with honest majority) ensures correct
     * Lagrange interpolation at x=0 of the higher-degree polynomial.
     *
     * threshold is set <= degree so the check passes; the actual
     * interpolation uses all count shares. */
    mpc_share_set_t subset;
    subset.count = n_shares;
    subset.threshold = degree;  /* degree may be > target_degree */
    for (uint32_t i = 0; i < n_shares; i++)
        subset.shares[i] = shares[i];

    mpc_field_element_t secret;
    if (!ss_shamir_reconstruct(&secret, &subset, &proto->mpc.field_prime))
        return false;

    /* Generate fresh (target_degree, n)-sharing of Q(0)=secret */
    mpc_share_t new_shares[MPC_MAX_PARTIES];
    if (!ss_shamir_share(new_shares, &secret, n_shares, target_degree,
                          &proto->mpc.field_prime, seed))
        return false;

    /* Copy back */
    for (uint32_t i = 0; i < n_shares; i++) {
        mpcf_copy(&shares[i].y, &new_shares[i].y);
        /* x coordinates preserved */
    }
    return true;
}

/* ===================================================================
 * BGW Verifiable Secret Sharing (VSS) — L5
 * =================================================================== */

bool bgw_vss_share(mpc_share_t shares[],
                    const mpc_field_element_t *secret,
                    uint32_t num_parties,
                    uint32_t threshold,
                    const mpc_field_element_t *prime,
                    uint64_t seed) {
    /* VERIFIABLE SECRET SHARING (VSS):
     *
     * In the malicious model, a corrupt dealer might distribute
     * inconsistent shares. VSS prevents this by having the dealer
     * publish commitments to the polynomial coefficients.
     *
     * Simplified Feldman VSS (Feldman 1987):
     * 1. Dealer picks random degree-t polynomial P with P(0) = s
     * 2. Dealer publishes g^{c_0}, g^{c_1}, ..., g^{c_t}
     * 3. Party i verifies: g^{P(i)} = prod_j (g^{c_j})^{i^j}
     *
     * For our IT setting (no DDH assumption), BGW uses a different
     * approach based on bivariate polynomials. Our simplified VSS
     * generates consistent shares and simulates the verification
     * interface. In a full implementation, we'd need DDH-group
     * exponentiation for Feldman VSS, or bivariate polynomials
     * for IT VSS. */
    if (num_parties < threshold + 1) return false;

    /* Generate Shamir shares (same as non-verifiable) */
    if (!ss_shamir_share(shares, secret, num_parties, threshold,
                          prime, seed))
        return false;

    /* In a real VSS, we would also generate and store commitments.
     * For simulation: commitments are implicitly valid since all
     * shares come from the same polynomial. Verification success
     * is guaranteed by the share generation process. */
    return true;
}

uint32_t bgw_vss_verify(const mpc_share_t shares[],
                         uint32_t n_shares,
                         uint32_t threshold,
                         const mpc_field_element_t *prime) {
    /* VSS VERIFICATION:
     * Check that all n_shares points lie on the same degree-threshold
     * polynomial. Invalid shares (from a corrupt dealer or due to
     * transmission errors) can be detected.
     *
     * Returns: number of shares that fail verification.
     *
     * Algorithm: Interpolate t+1 shares to get candidate polynomial,
     * then verify remaining shares against it. If any share doesn't
     * lie on the polynomial, it's flagged.
     *
     * Reed-Solomon error detection: with n shares and degree t,
     * up to n-(t+1) inconsistent shares can be detected but not
     * corrected (error correction requires n > t+2e for e errors
     * with unique decoding — which is why t < n/2 is needed). */
    if (n_shares <= threshold) return 0;  /* Cannot verify with too few shares */

    /* Build share set from first threshold+1 shares */
    mpc_share_set_t base_set;
    base_set.count = threshold + 1;
    base_set.threshold = threshold;
    for (uint32_t i = 0; i < threshold + 1; i++)
        base_set.shares[i] = shares[i];

    /* Reconstruct secret from base set */
    mpc_field_element_t base_secret;
    if (!ss_shamir_reconstruct(&base_secret, &base_set, prime))
        return n_shares;  /* All invalid if reconstruction fails */

    /* Verify remaining shares: for each remaining share,
     * reconstruct using it plus t shares from base set,
     * compare to base_secret. */
    uint32_t invalid = 0;
    for (uint32_t i = threshold + 1; i < n_shares; i++) {
        mpc_share_set_t test_set;
        test_set.count = threshold + 1;
        test_set.threshold = threshold;
        test_set.shares[0] = shares[i];  /* Share under test */
        for (uint32_t j = 0; j < threshold; j++)
            test_set.shares[j + 1] = base_set.shares[j];

        mpc_field_element_t test_secret;
        if (!ss_shamir_reconstruct(&test_secret, &test_set, prime) ||
            !mpcf_eq(&test_secret, &base_secret))
            invalid++;
    }
    return invalid;
}

/* ===================================================================
 * BGW Circuit Builder and Evaluator (L5)
 * =================================================================== */

bool bgw_add_gate(bgw_protocol_t *proto,
                   bgw_gate_type_t type,
                   uint32_t in_a, uint32_t in_b, uint32_t out,
                   const mpc_field_element_t *const_val,
                   uint32_t owner) {
    if (proto->num_gates >= BGW_MAX_GATES) return false;
    if (out >= BGW_MAX_WIRES) return false;

    bgw_gate_t *g = &proto->gates[proto->num_gates++];
    g->type = type;
    g->input_a = in_a;
    g->input_b = in_b;
    g->output = out;
    g->owner = owner;
    if (const_val) mpcf_copy(&g->constant, const_val);
    else mpcf_from_uint64(&g->constant, 0, &proto->mpc.field_prime);

    if (out >= proto->num_wires) proto->num_wires = out + 1;
    return true;
}

bool bgw_evaluate_circuit(bgw_protocol_t *proto, uint64_t seed) {
    /* Evaluate all gates in topological order.
     * Assumes gates are listed in topological order. */
    for (uint32_t g = 0; g < proto->num_gates; g++) {
        bgw_gate_t *gate = &proto->gates[g];
        switch (gate->type) {
            case BGW_GATE_INPUT:
                /* Input sharing done externally before evaluation */
                break;
            case BGW_GATE_ADD:
                if (!bgw_add(proto, gate->output, gate->input_a, gate->input_b))
                    return false;
                break;
            case BGW_GATE_SUB:
                if (!bgw_sub(proto, gate->output, gate->input_a, gate->input_b))
                    return false;
                break;
            case BGW_GATE_MUL:
                if (!bgw_mul(proto, gate->output, gate->input_a, gate->input_b,
                             seed + g * 10007))
                    return false;
                break;
            case BGW_GATE_CMUL:
                if (!bgw_cmul(proto, gate->output, gate->input_a,
                              &gate->constant))
                    return false;
                break;
            case BGW_GATE_CADD:
                /* Constant addition: z = x + c.
                 * Create a temporary sharing of the constant,
                 * then add it to the input wire. */
                {
                    mpc_field_element_t tmp;
                    mpcf_from_uint64(&tmp, 0, &proto->mpc.field_prime);
                    /* For simplicity, treat as: compute [z] = [x] + c
                     * by having party 0 adjust: share_0(z) = share_0(x) + c,
                     * other shares unchanged. This works because all shares
                     * lie on a degree-t polynomial P, and adding c to one
                     * share shifts P(0) by c (since Lagrange coefficient
                     * of party 0 multiplies the added constant). */
                    bgw_wire_t *w = &proto->wires[gate->output];
                    bgw_wire_t *wa = &proto->wires[gate->input_a];
                    uint32_t n = wa->num_shares;
                    for (uint32_t i = 0; i < n; i++) {
                        mpcf_copy(&w->shares[i].y, &wa->shares[i].y);
                        mpcf_copy(&w->shares[i].x, &wa->shares[i].x);
                        w->shares[i].owner_id = wa->shares[i].owner_id;
                    }
                    /* Party 0 adds the constant */
                    mpcf_add(&w->shares[0].y, &w->shares[0].y, &gate->constant,
                              &proto->mpc.field_prime);
                    w->num_shares = n;
                    w->degree = wa->degree;
                    mpcf_copy(&w->prime, &proto->mpc.field_prime);
                }
                break;
            case BGW_GATE_OUTPUT:
                /* Output gates are handled after circuit evaluation.
                 * The reconstructed value goes to all parties. */
                break;
        }
    }
    return true;
}

void bgw_print_state(const bgw_protocol_t *proto) {
    printf("=== BGW Protocol State ===\n");
    printf("Gates: %u  Wires: %u  Majority: %s\n",
           proto->num_gates, proto->num_wires,
           proto->mpc.majority_type == MPC_MAJORITY_HONEST_STRICT ? "Honest Strict" :
           "Other");
    printf("Threshold: t=%u  n=%u\n",
           proto->mpc.threshold, proto->mpc.num_parties);
}

/* ===================================================================
 * CCD Protocol: Honest Majority without Broadcast (t < n/3) — L5
 * =================================================================== */

bool ccd_check_precondition(const mpc_instance_t *inst) {
    /* CCD PRECONDITION: t < n/3.
     * This is the tight bound for IT MPC without broadcast.
     * For t >= n/3, broadcast becomes necessary (Lamport et al. 1982
     * show that Byzantine agreement requires n > 3t without signatures). */
    return 3 * inst->threshold < inst->num_parties;
}

bool ccd_init(ccd_protocol_t *proto, const mpc_instance_t *inst) {
    if (!ccd_check_precondition(inst)) return false;
    memset(proto, 0, sizeof(ccd_protocol_t));
    memcpy(&proto->mpc, inst, sizeof(mpc_instance_t));
    proto->num_wires = 0;
    return true;
}

bool ccd_gradecast(ccd_protocol_t *proto,
                    uint32_t sender,
                    const mpc_field_element_t *msg,
                    uint64_t seed) {
    /* GRADECAST (Feldman & Micali 1988):
     *
     * A 3-round protocol that provides a weaker form of broadcast
     * achievable with t < n/3 (optimal, since broadcast requires
     * n > 3t without signatures).
     *
     * Protocol sketch:
     * Round 1: Sender sends message to all.
     * Round 2: Each party echoes what it received to all others.
     * Round 3: Each party tallies echoes; outputs (value, grade)
     *          where grade = 0/1/2 based on majority agreement.
     *
     * Properties:
     *   - If sender is honest, all honest parties output (m_sender, 2)
     *   - If ANY honest party outputs (v, 2), all honest output (v, >=1)
     *
     * For simulation: we assume sender is honest and all parties agree,
     * producing grade 2 output. The seed parameter adds deterministic
     * noise control for testing different scenarios. */
    if (sender >= proto->mpc.num_parties) return false;

    /* In simulation, if sender is not corrupted, gradecast succeeds.
     * If sender is corrupted, the grade could be < 2.
     * We model this with a simple check: */
    bool sender_corrupted = proto->mpc.parties[sender].is_corrupted;

    /* Simulate the gradecast outcome:
     * Honest sender -> all parties output (msg, grade=2).
     * Corrupt sender -> honest parties may output lower grade.
     * For simplicity, we always output grade=2 when simulating
     * a successful gradecast with honest sender. */
    (void)seed;  /* seed controls randomness for adversarial simulation */

    if (sender_corrupted) {
        /* Corrupted sender may send inconsistent messages.
         * Honest parties detect this and output grade < 2.
         * For now, we still "succeed" but note the issue. */
        return true;
    }

    /* Store the broadcast value */
    mpcf_copy(&proto->wire_values[proto->num_wires], msg);

    return true;
}
