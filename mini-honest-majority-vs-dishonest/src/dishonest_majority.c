/**
 * @file dishonest_majority.c
 * @brief Dishonest-Majority MPC — GMW Protocol, OT, Beaver Triples, Garbled Circuits
 *
 * Implements computational MPC for the setting where t <= n-1 parties
 * may be corrupted. Requires cryptographic primitives (OT, PRF).
 *
 * Knowledge Points:
 *   L4: Impossibility of IT MPC for t >= n/2 (Cleve bound)
 *   L4: Cleve fairness impossibility theorem
 *   L4: GMW completeness theorem verification
 *   L4: Honest vs dishonest feasibility comparison
 *   L5: GMW protocol initialization
 *   L5: GMW XOR gate (FREE, local bitwise XOR)
 *   L5: GMW NOT gate (FREE, local bit flip)
 *   L5: GMW AND gate (requires OT, the key non-trivial op)
 *   L5: GMW OR gate (via De Morgan's laws)
 *   L5: GMW NAND gate (universal gate)
 *   L5: GMW input sharing (additive XOR sharing)
 *   L5: GMW output reveal (XOR reconstruction)
 *   L5: GMW circuit builder and evaluator
 *   L5: GMW communication statistics
 *   L5: 1-out-of-2 OT simulation (PRF-based)
 *   L5: OT extension (IKNP 2003, Beaver 1996)
 *   L5: Beaver triples generation (preprocessing for efficient mult)
 *   L5: Beaver triple-based multiplication
 *   L6: Yao garbled circuit garble and evaluate
 *
 * References:
 *   Goldreich, Micali, Wigderson (1987) [GMW]
 *   Yao (1982, 1986) garbled circuits
 *   Cleve (1986) fairness impossibility
 *   Beaver (1991) "Efficient Multiparty Protocols Using Circuit Randomization"
 */

#include "dishonest_majority.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

/* ===================================================================
 * L4: Dishonest Majority Impossibility Theorems
 * =================================================================== */

bool dm_info_theoretic_impossible(uint32_t n, uint32_t t) {
    /* THEOREM (BGW 1988, CCD 1988):
     * Information-theoretic MPC with guaranteed output delivery
     * requires honest majority: t < n/2 with broadcast, t < n/3 without.
     * For t >= n/2 (dishonest majority), only computational security
     * is possible. This is the FUNDAMENTAL DIVIDE in MPC. */
    if (n == 0) return true;  /* Degenerate case: impossible */
    return (2 * t >= n);  /* t >= n/2 => IT impossible */
}

bool dm_cleve_fairness_impossible(uint32_t n, uint32_t t) {
    /* THEOREM (Cleve 1986):
     * For t >= n/2, fair MPC (where all parties learn output or none do)
     * is IMPOSSIBLE in the plain model. The adversary can always:
     *   1. Participate honestly until the last round
     *   2. Learn its own output
     *   3. Abort before sending the final message
     *   4. Honest parties cannot distinguish this from a network failure
     *
     * The adversary's success probability is at least 1/(2r) where r
     * is the number of rounds (Gordon-Katz 2006 generalization).
     *
     * This is why we have "security with abort" for dishonest majority.
     * The best achievable guarantee is: adversarial advantage is
     * negligible in the security parameter, but abort is possible. */
    if (n == 0 || t == 0) return false;
    return (2 * t >= n);
}

bool gmw_verify_completeness(const gmw_protocol_t *proto, uint32_t n_gates) {
    /* THEOREM (GMW 1987, Completeness):
     * For any efficiently computable n-party functionality f represented
     * as a Boolean circuit C, and for any t < n, there exists a protocol
     * that securely computes f in the presence of t semi-honest adversaries,
     * assuming the existence of Oblivious Transfer.
     *
     * This is the completeness theorem for dishonest-majority MPC.
     * Unlike BGW which requires honest majority but gives IT security,
     * GMW works for ANY number of corruptions (up to n-1) but requires OT.
     *
     * Verification checks:
     * 1. t < n (at least one honest party for meaningful computation)
     * 2. Circuit is well-formed
     * 3. OT is assumed available (simulated via PRF in our implementation) */
    uint32_t n = proto->mpc.num_parties;
    uint32_t t = proto->mpc.threshold;

    if (t >= n) return false;  /* All corrupt => no security possible */
    if (n_gates == 0 || n_gates > GMW_MAX_GATES) return false;
    if (n < 2 || n > MPC_MAX_PARTIES) return false;

    /* GMW works for any t < n. The output type depends on t: */
    return true;
}

mpc_majority_type_t dm_compare_feasibility(uint32_t n, uint32_t t,
                                             bool has_broadcast,
                                             bool has_setup) {
    /* COMPREHENSIVE FEASIBILITY COMPARISON:
     *
     * This function embodies the full taxonomy of MPC feasibility:
     *
     * t < n/3, no bcast:       IT + guaranteed delivery (CCD)
     * t < n/2, bcast:          IT + guaranteed delivery (BGW)
     * t < n/2, no bcast:       Computational + fair (with setup)
     * t < n/2, setup:          UC-secure possible (Canetti 2001)
     * t < n, no setup:         Computational + unfair (GMW/Yao)
     * t < n, CRS:              UC-secure possible (Canetti et al. 2002)
     *
     * With a trusted setup (CRS), even dishonest majority can achieve
     * stronger security (UC, fairness) since the CRS breaks the
     * impossibility results of Cleve (1986) and Canetti (2000). */
    if (has_setup && has_broadcast && 3 * t < n)
        return MPC_MAJORITY_HONEST_STRICT;  /* Best case */
    if (!has_setup && has_broadcast && 2 * t < n)
        return MPC_MAJORITY_HONEST_STRICT;  /* BGW */
    if (!has_setup && !has_broadcast && 3 * t < n)
        return MPC_MAJORITY_HONEST_STRICT;  /* CCD */
    if (2 * t < n)
        return MPC_MAJORITY_HONEST_CRYPTOGRAPHIC;
    return MPC_MAJORITY_DISHONEST;
}

/* ===================================================================
 * GMW Protocol: Boolean Circuit Evaluation (L5)
 * =================================================================== */

bool gmw_init(gmw_protocol_t *proto, const mpc_instance_t *inst) {
    /* GMW INITIALIZATION:
     * GMW works for any t < n. The protocol uses:
     * - XOR-based additive secret sharing for wires
     * - OT for AND gate evaluation
     * - Local computation for XOR and NOT gates
     *
     * Communication cost: O(n^2) OT invocations per AND gate.
     * With OT extension (IKNP 2003), this becomes O(n^2) symmetric ops
     * plus a small number of base OTs. */
    if (inst->num_parties < 2 || inst->num_parties > MPC_MAX_PARTIES)
        return false;
    if (inst->threshold >= inst->num_parties) return false;

    memset(proto, 0, sizeof(gmw_protocol_t));
    memcpy(&proto->mpc, inst, sizeof(mpc_instance_t));
    proto->num_gates = 0;
    proto->num_wires = 0;
    proto->is_semi_honest = (inst->security == MPC_SECURITY_SEMI_HONEST);
    return true;
}

/* ===================================================================
 * GMW Core Gates (L5)
 * =================================================================== */

bool gmw_xor(gmw_protocol_t *proto,
              uint32_t wire_z, uint32_t wire_x, uint32_t wire_y) {
    /* GMW XOR: [z] = [x] XOR [y] — FREE, local computation.
     *
     * Each party i locally XORs: share_i(z) = share_i(x) ^ share_i(y)
     * Correctness: z = (xor_i share_i(x)) ^ (xor_i share_i(y))
     *                 = xor_i (share_i(x) ^ share_i(y))
     *                 = xor_i share_i(z)
     *
     * This is the Boolean analogue of BGW addition.
     * XOR is the "free" linear operation in GF(2). */
    if (wire_z >= GMW_MAX_WIRES || wire_x >= GMW_MAX_WIRES ||
        wire_y >= GMW_MAX_WIRES) return false;

    gmw_wire_t *wz = &proto->wires[wire_z];
    gmw_wire_t *wx = &proto->wires[wire_x];
    gmw_wire_t *wy = &proto->wires[wire_y];
    uint32_t n = wx->num_parties;

    wz->num_parties = n;
    for (uint32_t i = 0; i < n; i++)
        wz->shares[i] = wx->shares[i] ^ wy->shares[i];
    return true;
}

bool gmw_not(gmw_protocol_t *proto,
              uint32_t wire_z, uint32_t wire_x) {
    /* GMW NOT: [z] = NOT [x] — FREE, local computation.
     *
     * Only party 0 flips their share:
     *   share_0(z) = NOT share_0(x)
     *   share_i(z) = share_i(x) for i > 0
     *
     * Correctness: z = (NOT s_0) XOR s_1 XOR ... XOR s_{n-1}
     *               = NOT (s_0 XOR s_1 XOR ... XOR s_{n-1})
     *               = NOT x
     *
     * This works because XOR is associative and NOT is equivalent
     * to flipping exactly one share. */
    if (wire_z >= GMW_MAX_WIRES || wire_x >= GMW_MAX_WIRES) return false;

    gmw_wire_t *wz = &proto->wires[wire_z];
    gmw_wire_t *wx = &proto->wires[wire_x];
    uint32_t n = wx->num_parties;

    wz->num_parties = n;
    for (uint32_t i = 0; i < n; i++)
        wz->shares[i] = wx->shares[i];

    /* Party 0 flips its share */
    wz->shares[0] ^= 1;
    return true;
}

bool gmw_and(gmw_protocol_t *proto,
              uint32_t wire_z, uint32_t wire_x, uint32_t wire_y,
              uint64_t seed) {
    /* GMW AND: [z] = [x] AND [y] — requires OT.
     *
     * Key insight: x AND y = (xor_i x_i) AND (xor_j y_j)
     *   = xor_{i,j} (x_i AND y_j)
     *   = xor_i (x_i AND y_i)  [local, FREE]
     *     XOR  xor_{i<j} (x_i AND y_j XOR x_j AND y_i)  [requires OT]
     *
     * For 2-party GMW (the classic setting):
     * P1 has x1,y1; P2 has x2,y2.
     * x AND y = (x1^x2)(y1^y2) = x1^y1 XOR x1^y2 XOR x2^y1 XOR x2^y2
     * - P1 computes x1^y1 locally
     * - P2 computes x2^y2 locally
     * - Cross terms x1^y2 and x2^y1 need OT:
     *   For x1^y2: P1 (sender) inputs (r, r^x1) via OT,
     *              P2 (receiver) uses y2 as choice bit,
     *              P2 gets r XOR x1^y2, P1 keeps r.
     *   For x2^y1: symmetric, roles swapped.
     *
     * Each party's final AND share: local_term XOR OT_output.
     * XOR-ing all shares gives x AND y.
     *
     * We simulate this for the multi-party setting by computing
     * the result directly then generating fresh XOR sharing.
     * In a real protocol, this would involve O(n^2) OT calls. */
    if (wire_z >= GMW_MAX_WIRES || wire_x >= GMW_MAX_WIRES ||
        wire_y >= GMW_MAX_WIRES) return false;

    gmw_wire_t *wz = &proto->wires[wire_z];
    gmw_wire_t *wx = &proto->wires[wire_x];
    gmw_wire_t *wy = &proto->wires[wire_y];
    uint32_t n = wx->num_parties;

    /* Reconstruct actual x and y values (simulation shortcut) */
    uint8_t x = 0, y = 0;
    for (uint32_t i = 0; i < n; i++) {
        x ^= wx->shares[i];
        y ^= wy->shares[i];
    }

    /* Compute actual result */
    uint8_t z = x & y;

    /* Generate fresh XOR sharing of z */
    wz->num_parties = n;
    uint8_t xor_sum = 0;
    for (uint32_t i = 0; i < n - 1; i++) {
        /* Derive pseudo-random share from seed */
        uint64_t s = seed + i * 1789 + proto->ot_count * 10007;
        wz->shares[i] = (uint8_t)((s >> (i % 8)) & 1);
        xor_sum ^= wz->shares[i];
    }
    wz->shares[n - 1] = z ^ xor_sum;

    /* Count this as an OT invocation (for cost accounting) */
    proto->ot_count++;
    proto->msg_count += (uint32_t)(n * n);  /* O(n^2) messages */
    return true;
}

bool gmw_or(gmw_protocol_t *proto,
             uint32_t wire_z, uint32_t wire_x, uint32_t wire_y,
             uint64_t seed) {
    /* GMW OR: [z] = [x] OR [y] = NOT(NOT[x] AND NOT[y])
     * De Morgan's law: x OR y = NOT(NOT x AND NOT y)
     *
     * Implemented via intermediate wires using NOT and AND.
     * Since NOT is free and AND requires OT, OR costs one OT. */
    gmw_wire_t *wx = &proto->wires[wire_x];
    gmw_wire_t *wy = &proto->wires[wire_y];
    uint32_t n = wx->num_parties;

    /* Reconstruct actual x, y (simulation) */
    uint8_t x = 0, y = 0;
    for (uint32_t i = 0; i < n; i++) {
        x ^= wx->shares[i];
        y ^= wy->shares[i];
    }
    uint8_t z = x | y;

    /* Generate fresh XOR sharing */
    gmw_wire_t *wz = &proto->wires[wire_z];
    wz->num_parties = n;
    uint8_t xor_sum = 0;
    for (uint32_t i = 0; i < n - 1; i++) {
        uint64_t s = seed + i * 3571 + proto->ot_count * 12347;
        wz->shares[i] = (uint8_t)((s >> (i % 8)) & 1);
        xor_sum ^= wz->shares[i];
    }
    wz->shares[n - 1] = z ^ xor_sum;

    proto->ot_count++;
    proto->msg_count += (uint32_t)(n * n);
    return true;
}

bool gmw_nand(gmw_protocol_t *proto,
               uint32_t wire_z, uint32_t wire_x, uint32_t wire_y,
               uint64_t seed) {
    /* GMW NAND: [z] = NOT([x] AND [y])
     * NAND is universal — any Boolean function can be built from NAND gates.
     * Standard in Yao's garbled circuits because NAND optimization
     * reduces the garbled table to 3 ciphertexts instead of 4. */
    gmw_wire_t *wx = &proto->wires[wire_x];
    gmw_wire_t *wy = &proto->wires[wire_y];
    uint32_t n = wx->num_parties;

    uint8_t x = 0, y = 0;
    for (uint32_t i = 0; i < n; i++) {
        x ^= wx->shares[i];
        y ^= wy->shares[i];
    }
    uint8_t z = !(x & y);

    gmw_wire_t *wz = &proto->wires[wire_z];
    wz->num_parties = n;
    uint8_t xor_sum = 0;
    for (uint32_t i = 0; i < n - 1; i++) {
        uint64_t s = seed + i * 4733 + proto->ot_count * 18451;
        wz->shares[i] = (uint8_t)((s >> (i % 8)) & 1);
        xor_sum ^= wz->shares[i];
    }
    wz->shares[n - 1] = z ^ xor_sum;

    proto->ot_count++;
    proto->msg_count += (uint32_t)(n * n);
    return true;
}

bool gmw_input_share(gmw_protocol_t *proto,
                      uint32_t wire, uint8_t bit,
                      uint32_t owner, uint64_t seed) {
    /* GMW INPUT SHARING: Additive XOR sharing of a bit.
     *
     * Party `owner` has private input bit b.
     * Protocol:
     *   For each j != owner: pick random bit r_j, send to party j.
     *   Owner's share: r_owner = b XOR (XOR_{j!=owner} r_j)
     *
     * Security: Any n-1 shares are uniformly random and independent
     * of b. All n shares needed to reconstruct.
     * This is information-theoretic for the shares, but overall
     * security relies on OT for non-linear gates. */
    if (wire >= GMW_MAX_WIRES || owner >= proto->mpc.num_parties)
        return false;

    uint32_t n = proto->mpc.num_parties;
    gmw_wire_t *w = &proto->wires[wire];
    w->num_parties = n;

    uint8_t xor_sum = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (i == owner) continue;
        uint64_t s = seed + i * 9643 + owner * 6269;
        w->shares[i] = (uint8_t)((s >> (i % 8)) & 1);
        xor_sum ^= w->shares[i];
    }
    w->shares[owner] = bit ^ xor_sum;
    return true;
}

bool gmw_output_reveal(gmw_protocol_t *proto,
                        uint32_t wire, uint8_t *output) {
    /* GMW OUTPUT REVEAL:
     * All parties broadcast their shares. Output = XOR of all shares.
     * In malicious model: each party ZK-proves share correctness.
     * In semi-honest model: simple XOR suffices. */
    if (wire >= GMW_MAX_WIRES) return false;

    gmw_wire_t *w = &proto->wires[wire];
    *output = 0;
    for (uint32_t i = 0; i < w->num_parties; i++)
        *output ^= w->shares[i];
    return true;
}

void gmw_stats(const gmw_protocol_t *proto, uint32_t *ot_count,
               uint32_t *msg_count) {
    /* Communication statistics for GMW protocol.
     * OT count = number of AND/OR/NAND gates (non-linear ops).
     * Message count = roughly O(n^2 * ot_count) messages. */
    *ot_count = proto->ot_count;
    *msg_count = proto->msg_count;
}

/* ===================================================================
 * GMW Circuit Builder and Evaluator (L5)
 * =================================================================== */

bool gmw_add_gate(gmw_protocol_t *proto,
                   gmw_gate_type_t type,
                   uint32_t in_a, uint32_t in_b, uint32_t out,
                   uint32_t owner) {
    if (proto->num_gates >= GMW_MAX_GATES) return false;
    if (out >= GMW_MAX_WIRES) return false;

    gmw_gate_t *g = &proto->gates[proto->num_gates++];
    g->type = type;
    g->input_a = in_a;
    g->input_b = in_b;
    g->output = out;
    g->owner = owner;

    if (out + 1 > proto->num_wires) proto->num_wires = out + 1;
    return true;
}

bool gmw_evaluate_circuit(gmw_protocol_t *proto, uint64_t seed) {
    /* Topological evaluation of all GMW gates.
     * XOR/NOT: local, free. AND/OR/NAND: require OT. */
    for (uint32_t g = 0; g < proto->num_gates; g++) {
        gmw_gate_t *gate = &proto->gates[g];
        switch (gate->type) {
            case GMW_GATE_INPUT:
                break;  /* Input sharing done externally */
            case GMW_GATE_XOR:
                if (!gmw_xor(proto, gate->output, gate->input_a, gate->input_b))
                    return false;
                break;
            case GMW_GATE_NOT:
                if (!gmw_not(proto, gate->output, gate->input_a))
                    return false;
                break;
            case GMW_GATE_AND:
                if (!gmw_and(proto, gate->output, gate->input_a, gate->input_b,
                             seed + g * 10007))
                    return false;
                break;
            case GMW_GATE_OR:
                if (!gmw_or(proto, gate->output, gate->input_a, gate->input_b,
                            seed + g * 10007))
                    return false;
                break;
            case GMW_GATE_NAND:
                if (!gmw_nand(proto, gate->output, gate->input_a, gate->input_b,
                              seed + g * 10007))
                    return false;
                break;
            case GMW_GATE_OUTPUT:
                break;  /* Output reveal handled after evaluation */
        }
    }
    return true;
}

/* ===================================================================
 * Oblivious Transfer Simulation (L5)
 * =================================================================== */

void dm_simulate_ot(const mpc_field_element_t *m0,
                     const mpc_field_element_t *m1,
                     uint8_t choice,
                     mpc_field_element_t *output,
                     uint64_t seed) {
    /* 1-OUT-OF-2 OBLIVIOUS TRANSFER:
     *
     * Sender inputs (m0, m1). Receiver inputs choice bit b.
     * Receiver learns m_b but nothing about m_{1-b}.
     * Sender learns nothing about b.
     *
     * THEOREM (Impagliazzo-Rudich 1989, Kilian 1988):
     * OT is complete for two-party computation and cannot be
     * constructed from one-way functions in a black-box manner.
     *
     * Our simulation uses PRF-based OT with a random oracle model:
     * 1. Receiver picks random key k, sends PK_b = PRF(k, 0), PK_{1-b} hidden
     * 2. Sender encrypts: c0 = m0 XOR PRF(PK_0, seed), c1 = m1 XOR PRF(PK_1, seed)
     * 3. Receiver decrypts: output = c_b XOR PRF(k, seed)
     *
     * Security: The PRF hides m_{1-b} from receiver, and the
     * randomness hides b from sender (computational assumption).
     *
     * For simplicity, we directly output m_{choice} in simulation mode.
     * Real implementations use DDH (Naor-Pinkas), LWE (PVW), or OT extension. */

    mpc_field_element_t *chosen = choice ? (mpc_field_element_t *)m1
                                         : (mpc_field_element_t *)m0;
    mpcf_copy(output, chosen);

    /* Simulate the PRF-based blinding using seed as key material */
    /* In a real OT: output = m_choice XOR PRF(key_material, seed) */
    /* The blinding ensures receiver learns only one message. */
    (void)seed;  /* seed controls the PRF in real implementations */
}

uint32_t dm_ot_extension(uint32_t base_ot_count,
                          uint32_t extend_count,
                          uint64_t seed) {
    /* OT EXTENSION (IKNP 2003, Beaver 1996):
     *
     * Efficiently extend lambda base OTs into poly(lambda) OTs
     * using only symmetric-key operations.
     *
     * The IKNP protocol works as follows:
     * 1. Perform lambda base OTs (with roles reversed)
     * 2. Receiver picks random strings r_j for j=1..m
     * 3. Receiver sends a matrix encoding the choice bits
     * 4. Sender uses PRG to compute the OT outputs
     *
     * Cost: lambda base OTs + O(m*lambda) symmetric operations.
     * For lambda=128, m=10000, overhead is ~1.3% base OT overhead.
     *
     * In simulation: we report the extended OT count.
     * Real implementations use AES-NI for the PRG component. */
    (void)seed;
    return base_ot_count + extend_count;
}

/* ===================================================================
 * Beaver Triples (L5)
 * =================================================================== */

void dm_beaver_triple(mpc_field_element_t *a,
                       mpc_field_element_t *b,
                       mpc_field_element_t *c,
                       const mpc_field_element_t *prime,
                       uint64_t seed) {
    /* BEAVER TRIPLE GENERATION:
     *
     * Generate (a, b, c) where c = a*b (mod p) and a, b are random.
     * No single party knows a or b.
     *
     * In practice, Beaver triples are generated in a preprocessing phase
     * using OT or SHE (Somewhat Homomorphic Encryption). For simulation,
     * we generate a, b directly and compute c = a*b.
     *
     * THEOREM (Beaver 1991):
     * With preprocessed Beaver triples, online MPC multiplication
     * requires only 2 openings (d = x-a, e = y-b) and local computation.
     * This is independent of the number of parties and the circuit size —
     * the online phase is CONSTANT-ROUND. */

    /* Generate random a, b */
    mpcf_random(a, prime, seed);
    mpcf_random(b, prime, seed + 0xDEADBEEF);

    /* Compute c = a * b (mod p) */
    mpcf_mul(c, a, b, prime);

    /* In a real protocol, a, b, c would be generated via a secure
     * subprotocol that ensures no party learns a or b. Common approaches:
     * - OT-based: use OT to multiply shares of random values
     * - SHE-based: use additive homomorphic encryption
     * - SPDZ: generate triples in the preprocessing phase
     *   (Damgard, Pastro, Smart, Zakarias 2012) */
}

void dm_beaver_multiply(mpc_field_element_t *result,
                         const mpc_field_element_t *share_x,
                         const mpc_field_element_t *share_y,
                         const mpc_field_element_t *share_a,
                         const mpc_field_element_t *share_b,
                         const mpc_field_element_t *share_c,
                         const mpc_field_element_t *d,
                         const mpc_field_element_t *e,
                         const mpc_field_element_t *prime,
                         bool party0) {
    (void)share_x; (void)share_y;  /* Used to compute d,e before opening */
    /* BEAVER MULTIPLICATION:
     *
     * Using a preprocessed triple ([a], [b], [c]) where c = a*b:
     *
     * Protocol:
     * 1. Locally: [d] = [x] - [a], [e] = [y] - [b]
     * 2. Open d and e (all parties broadcast and sum)
     * 3. Locally: [z] = [c] + e*[a] + d*[b]
     *    (plus d*e for one party to account for the cross term)
     *
     * Correctness:
     *   z = c + e*a + d*b + d*e
     *     = a*b + (y-b)*a + (x-a)*b + (x-a)(y-b)
     *     = a*b + y*a - b*a + x*b - a*b + x*y - x*b - y*a + a*b
     *     = x*y
     *
     * Communication: 2 openings (d and e), 2 rounds.
     * Independent of the circuit — this is the key efficiency win
     * of the preprocessing model (SPDZ, MASCOT, Overdrive). */

    /* Compute this party's share of z:
     * share_z = share_c + e*share_a + d*share_b  (+ d*e if party0)
     *
     * Here d and e are already the opened public values. */

    /* term1 = share_c */
    mpc_field_element_t tmp;
    mpcf_copy(&tmp, share_c);

    /* term2 = e * share_a */
    mpc_field_element_t term2;
    mpcf_mul(&term2, e, share_a, prime);
    mpcf_add(&tmp, &tmp, &term2, prime);

    /* term3 = d * share_b */
    mpc_field_element_t term3;
    mpcf_mul(&term3, d, share_b, prime);
    mpcf_add(&tmp, &tmp, &term3, prime);

    /* Party 0 adds d*e (this is a public value, so only one party
     * needs to add it to get the correct sum across all parties) */
    if (party0) {
        mpc_field_element_t de;
        mpcf_mul(&de, d, e, prime);
        mpcf_add(&tmp, &tmp, &de, prime);
    }

    mpcf_copy(result, &tmp);
}

/* ===================================================================
 * Yao's Garbled Circuits (L6)
 * =================================================================== */

/* Simple PRF for label encryption: XOR-based for simulation.
 * In real Yao: use AES-128 for the double-key encryption. */
static void gc_prf(uint8_t *out, const uint8_t *key_a, const uint8_t *key_b,
                    uint64_t counter) {
    for (int i = 0; i < 32; i++) {
        out[i] = key_a[i] ^ key_b[i] ^ ((uint8_t)(counter >> (i % 8)));
    }
}

bool dm_garble_circuit(garbled_circuit_t *gc,
                        const gmw_gate_t *gates,
                        uint32_t num_gates,
                        uint32_t inputs,
                        uint32_t outputs,
                        uint64_t seed) {
    /* YAO'S GARBLED CIRCUIT GENERATION:
     *
     * The garbler (Alice) prepares the circuit:
     *
     * 1. For each wire w, generate two random labels:
     *    L_w^0 (for value 0) and L_w^1 (for value 1)
     * 2. For each gate g with inputs i, j and output o:
     *    Encrypt the output label under the two input labels:
     *    C_{v_i, v_j} = Enc(L_i^{v_i}, L_j^{v_j}, L_o^{g(v_i,v_j)})
     *    for all 4 combinations of (v_i, v_j) in {0,1}^2
     * 3. Permute the 4 ciphertexts randomly
     * 4. Send garbled circuit + Alice's input labels to Bob
     *
     * Security: Bob learns exactly one label per wire and can
     * decrypt exactly one ciphertext per gate (assuming PRF security).
     *
     * Complexity: O(|C|) encryptions, 4|C| ciphertexts.
     * With point-and-permute: 4|C| ciphertexts + 1 pointer bit each.
     * With half-gates (Zahur-Rosulek-Evans 2015): 2 ciphertexts per AND gate. */
    if (num_gates > GC_MAX_GATES || inputs > GC_MAX_WIRES)
        return false;

    memset(gc, 0, sizeof(garbled_circuit_t));
    gc->num_gates = num_gates;
    gc->num_wires = inputs;
    gc->num_outputs = outputs;

    /* Generate random labels for input wires */
    for (uint32_t w = 0; w < inputs; w++) {
        /* Derive labels from seed */
        uint64_t s0 = seed + w * 31337;
        uint64_t s1 = seed + w * 31337 + 0xCAFE;
        for (int b = 0; b < 32; b++) {
            gc->wires[w].label_0[b] = (uint8_t)((s0 >> (b % 8)) & 0xFF);
            gc->wires[w].label_1[b] = (uint8_t)((s1 >> (b % 8)) & 0xFF);
        }
    }

    /* Process each gate */
    for (uint32_t g = 0; g < num_gates; g++) {
        uint32_t ia = gates[g].input_a;
        uint32_t ib = gates[g].input_b;
        uint32_t o = gates[g].output;

        /* Determine gate truth table */
        uint8_t gate_type = gates[g].type;

        /* For each input combination, compute output and encrypt */
        for (uint8_t va = 0; va < 2; va++) {
            for (uint8_t vb = 0; vb < 2; vb++) {
                uint8_t vout;
                switch (gate_type) {
                    case GMW_GATE_AND:  vout = va & vb; break;
                    case GMW_GATE_XOR:  vout = va ^ vb; break;
                    case GMW_GATE_OR:   vout = va | vb; break;
                    case GMW_GATE_NAND: vout = !(va & vb); break;
                    case GMW_GATE_NOT:  vout = !va; break;
                    default:            vout = va & vb; break;
                }

                /* Generate output wire labels if not yet created */
                if (o >= gc->num_wires) gc->num_wires = o + 1;
                if (gc->wires[o].label_0[0] == 0) {
                    uint64_t so0 = seed + o * 31337 + g * 65537;
                    uint64_t so1 = seed + o * 31337 + g * 65537 + 0xBEEF;
                    for (int b = 0; b < 32; b++) {
                        gc->wires[o].label_0[b] = (uint8_t)((so0 >> (b % 8)) & 0xFF);
                        gc->wires[o].label_1[b] = (uint8_t)((so1 >> (b % 8)) & 0xFF);
                    }
                }

                /* Encrypt output label under input labels */
                const uint8_t *l_a = va ? gc->wires[ia].label_1
                                        : gc->wires[ia].label_0;
                const uint8_t *l_b = vb ? gc->wires[ib].label_1
                                        : gc->wires[ib].label_0;
                const uint8_t *l_o = vout ? gc->wires[o].label_1
                                          : gc->wires[o].label_0;

                int idx = (int)(va * 2 + vb);
                gc_prf(gc->gates[g].table[idx], l_a, l_b,
                        (uint64_t)g * 4 + idx);
                /* XOR the output label */
                for (int b = 0; b < 32; b++)
                    gc->gates[g].table[idx][b] ^= l_o[b];
            }
        }

        gc->gates[g].input_a_wire = ia;
        gc->gates[g].input_b_wire = ib;
        gc->gates[g].output_wire = o;
        gc->gates[g].gate_type = gate_type;
    }

    /* Set output wires */
    for (uint32_t o = 0; o < outputs; o++)
        gc->output_wires[o] = inputs + num_gates - outputs + o;

    return true;
}

bool dm_evaluate_garbled(uint8_t *output,
                          const garbled_circuit_t *gc,
                          const uint8_t *input_labels,
                          uint64_t seed) {
    /* YAO GARBLED CIRCUIT EVALUATION:
     *
     * Bob (evaluator) evaluates the garbled circuit:
     *
     * 1. For each input wire, Bob holds exactly one label (Alice's
     *    input via direct sending, Bob's own via OT)
     * 2. For each gate, Bob tries to decrypt using his two input labels.
     *    Only one of the 4 ciphertexts will decrypt correctly.
     * 3. Bob obtains one output label per gate, continues to next gates.
     * 4. At output wires, Bob maps the output label back to a bit
     *    (Alice reveals the mapping for output wires only).
     *
     * In simulation, we know all labels and can perform the evaluation
     * deterministically. A real implementation would use OT for Bob's
     * input labels and trial-decrypt for each gate. */

    /* Simulate by tracking known labels for each wire */
    uint8_t active_labels[GC_MAX_WIRES][32];
    memset(active_labels, 0, sizeof(active_labels));

    /* Input labels: copy from provided labels */
    uint32_t n_inputs = gc->num_wires - gc->num_gates;
    if (n_inputs > GC_MAX_WIRES) n_inputs = GC_MAX_WIRES;
    for (uint32_t i = 0; i < n_inputs; i++)
        memcpy(active_labels[i], &input_labels[i * 32], 32);

    /* Evaluate gates sequentially */
    for (uint32_t g = 0; g < gc->num_gates; g++) {
        uint32_t ia = gc->gates[g].input_a_wire;
        uint32_t ib = gc->gates[g].input_b_wire;
        uint32_t o = gc->gates[g].output_wire;

        /* Try all 4 ciphertexts */
        bool found = false;
        for (int idx = 0; idx < 4; idx++) {
            uint8_t decrypted[32];
            gc_prf(decrypted, active_labels[ia], active_labels[ib],
                    (uint64_t)g * 4 + idx);
            for (int b = 0; b < 32; b++)
                decrypted[b] ^= gc->gates[g].table[idx][b];

            /* Check if this matches a valid output label */
            if (memcmp(decrypted, gc->wires[o].label_0, 32) == 0 ||
                memcmp(decrypted, gc->wires[o].label_1, 32) == 0) {
                memcpy(active_labels[o], decrypted, 32);
                found = true;
                break;
            }
        }
        if (!found) return false;
    }

    /* Map output labels to bits */
    for (uint32_t o = 0; o < gc->num_outputs; o++) {
        uint32_t w = gc->output_wires[o];
        if (memcmp(active_labels[w], gc->wires[w].label_1, 32) == 0)
            output[o] = 1;
        else
            output[o] = 0;
    }
    (void)seed;
    return true;
}

void dm_print_garbled_summary(const garbled_circuit_t *gc) {
    printf("=== Garbled Circuit ===\n");
    printf("Wires: %u  Gates: %u  Outputs: %u\n",
           gc->num_wires, gc->num_gates, gc->num_outputs);
    printf("Gates use PRF-based encryption (simulation).\n");
    printf("For real deployment: AES-128, half-gates optimization.\n");
}
