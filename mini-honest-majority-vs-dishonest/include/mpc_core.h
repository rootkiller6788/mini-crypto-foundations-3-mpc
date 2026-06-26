/**
 * @file mpc_core.h
 * @brief Core MPC type definitions and constants
 *
 * This module covers the foundational definitions of Secure Multi-Party
 * Computation (MPC), based on the seminal works:
 *   - Yao (1982): "Protocols for Secure Computations" (Garbled Circuits)
 *   - Goldreich, Micali, Wigderson (1987): "How to Play Any Mental Game"
 *   - Ben-Or, Goldwasser, Wigderson (1988): "Completeness Theorems for
 *     Non-Cryptographic Fault-Tolerant Distributed Computation"
 *   - Chaum, Crépeau, Damgård (1988): "Multiparty Unconditionally Secure
 *     Protocols"
 *
 * Knowledge Coverage:
 *   L1: MPC definition, ideal/real world, security models, threshold
 *   L2: Information-theoretic vs computational security, fairness
 *   L3: Finite fields, polynomial arithmetic, Vandermonde matrices
 */

#ifndef MPC_CORE_H
#define MPC_CORE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* ================================================================
 * L1: Core Definitions
 * ================================================================ */

/**
 * Security model for MPC protocols.
 *
 * - SEMI_HONEST (also called "honest-but-curious" or "passive"):
 *   Adversary follows the protocol correctly but attempts to learn
 *   additional information from the transcript. This is the baseline
 *   model used in Yao's garbled circuits and GMW.
 *
 * - MALICIOUS (also called "active"):
 *   Adversary may arbitrarily deviate from the protocol. Requires
 *   stronger techniques: ZK proofs, MACs, cut-and-choose.
 *   Impossibility result: dishonest majority with guaranteed output
 *   delivery requires computational assumptions.
 *
 * - COVERT:
 *   Adversary may cheat but is deterred by a non-zero probability
 *   of being caught. Introduced by Aumann & Lindell (2007).
 *   Pragmatic middle ground between semi-honest and malicious.
 */
typedef enum {
    MPC_SECURITY_SEMI_HONEST  = 0,  /**< Passive/honest-but-curious adversary */
    MPC_SECURITY_MALICIOUS    = 1,  /**< Active adversary, arbitrary deviation */
    MPC_SECURITY_COVERT       = 2   /**< Covert adversary, deterrence-based */
} mpc_security_model_t;

/**
 * Majority type classification.
 *
 * This is the central taxonomy of this submodule:
 *
 * - HONEST_MAJORITY (strict): t < n/2 (or t < n/3 depending on model)
 *   Information-theoretic (perfect/statistical) security is possible.
 *   BGW and CCD protocols achieve this.
 *   Lower bound: honest majority is necessary for information-theoretic
 *   security with guaranteed output delivery (without broadcast, t < n/2;
 *   with broadcast and no private channels, t < n/3).
 *
 * - DISHONEST_MAJORITY: t ≤ n-1 (adversary controls all but one party)
 *   Only computational security is possible. Requires cryptographic
 *   assumptions (e.g., existence of OT, OWF). GMW and Yao protocols
 *   achieve this. Fairness is impossible in general (Cleve 1986).
 *
 * - CRYPTOGRAPHIC_HONEST_MAJORITY: t < n/2 but only computational security
 *   for efficiency. Useful when information-theoretic is too expensive.
 */
typedef enum {
    MPC_MAJORITY_HONEST_STRICT         = 0,  /**< t < n/2 or t < n/3, info-theoretic */
    MPC_MAJORITY_HONEST_CRYPTOGRAPHIC  = 1,  /**< t < n/2, computational only */
    MPC_MAJORITY_DISHONEST             = 2   /**< t ≤ n-1, computational required */
} mpc_majority_type_t;

/**
 * Adversary corruption model.
 *
 * - STATIC: The set of corrupted parties is fixed before protocol execution.
 *   Standard in most early MPC literature (BGW, CCD, GMW, Yao).
 *
 * - ADAPTIVE: The adversary can corrupt parties dynamically during protocol
 *   execution, based on information learned so far. Stronger adversary.
 *   Requires additional techniques like proactive secret sharing.
 *
 * - MOBILE: Corrupted parties can be "healed" between protocol phases.
 *   Used in proactive security models (Ostrovsky & Yung 1991).
 *   Relevant for long-running systems.
 */
typedef enum {
    MPC_CORRUPTION_STATIC   = 0,  /**< Fixed corruption set a priori */
    MPC_CORRUPTION_ADAPTIVE = 1,  /**< Dynamic corruption during execution */
    MPC_CORRUPTION_MOBILE   = 2   /**< Parties can be healed between phases */
} mpc_corruption_model_t;

/**
 * Communication model for MPC.
 *
 * - SYNCHRONOUS: Parties proceed in synchronized rounds. Standard model
 *   in BGW, CCD, GMW. Requires a bound on message delay.
 *
 * - ASYNCHRONOUS: No timing assumptions. Messages can be delayed arbitrarily.
 *   Requires t < n/3 even for computational security (Ben-Or, Canetti,
 *   Goldreich 1993; Ben-Or, Kelmer, Rabin 1994).
 *
 * - PARTIALLY_SYNCHRONOUS: Bounded delay after GST (Global Stabilization Time).
 *   Relevant for real-world deployments (e.g., blockchain MPC).
 */
typedef enum {
    MPC_SYNC_FULLY_SYNC      = 0,  /**< Synchronous rounds, bounded delay */
    MPC_SYNC_ASYNC           = 1,  /**< Asynchronous, no timing assumptions */
    MPC_SYNC_PARTIALLY_SYNC  = 2   /**< Eventually synchronous after GST */
} mpc_synchrony_model_t;

/**
 * Ideal functionality for output delivery.
 *
 * - GUARANTEED_DELIVERY: All honest parties receive output.
 *   Possible for honest majority (BGW, CCD). Impossible for dishonest
 *   majority in standard model unless fairness is sacrificed.
 *
 * - FAIR: If adversary learns output, then all honest parties do too.
 *   Requires honest majority in general (Cleve 1986 shows impossibility
 *   for t ≥ n/2 without additional assumptions).
 *
 * - UNFAIR: Adversary may learn output and abort before honest parties.
 *   This is the best achievable for dishonest majority without setup.
 *
 * - IDENTIFIABLE_ABORT: If protocol aborts, honest parties identify at
 *   least one corrupted party. Stronger than simple abort.
 *   (Ishai, Ostrovsky, Zikas 2012)
 */
typedef enum {
    MPC_OUTPUT_GUARANTEED_DELIVERY  = 0,  /**< All honest parties get output */
    MPC_OUTPUT_FAIR                 = 1,  /**< All or nothing delivery */
    MPC_OUTPUT_UNFAIR               = 2,  /**< Adversary may abort selectively */
    MPC_OUTPUT_IDENTIFIABLE_ABORT   = 3   /**< Abort with identified cheater */
} mpc_output_type_t;

/* ================================================================
 * Protocol participant structure
 * ================================================================ */

/** Maximum number of parties supported */
#define MPC_MAX_PARTIES  64

/** Maximum size of a field element in bytes */
#define MPC_FIELD_ELEMENT_BYTES  32

/**
 * Finite field element.
 *
 * We use GF(p) for prime p. For concreteness, default to a 256-bit prime
 * (close to 2^256 - 2^32 - 977, the secp256k1 prime) suitable for
 * both information-theoretic (BGW) and computational (GMW) protocols.
 * Smaller fields (e.g., 61-bit) can be used for testing/education.
 */
typedef struct {
    uint64_t limbs[4];  /**< 256-bit field element stored as 4×64-bit limbs */
} mpc_field_element_t;

/**
 * A single party in the MPC protocol.
 */
typedef struct {
    uint32_t party_id;        /**< 0-based party index */
    bool     is_corrupted;    /**< Whether this party is controlled by adversary */
    bool     is_active;       /**< Whether this party is participating */
    uint8_t  private_key[32]; /**< Private key material (for comp. security) */
} mpc_party_t;

/**
 * MPC protocol instance.
 *
 * This struct captures the full configuration and state of an MPC
 * execution. It embodies the definition of MPC as a randomized
 * functionality f: ({0,1}^*)^n → ({0,1}^*)^n where n parties
 * each hold input x_i and receive output y_i.
 */
typedef struct {
    /* Configuration */
    uint32_t                    num_parties;   /**< n: total number of parties */
    uint32_t                    threshold;     /**< t: maximum corrupted parties */
    mpc_security_model_t        security;      /**< Semi-honest/malicious/covert */
    mpc_majority_type_t         majority_type; /**< Honest/dishonest majority */
    mpc_corruption_model_t      corruption;    /**< Static/adaptive/mobile */
    mpc_synchrony_model_t       synchrony;     /**< Sync/async/partially sync */
    mpc_output_type_t           output_type;   /**< Output delivery guarantee */

    /* Finite field for arithmetic */
    mpc_field_element_t         field_prime;   /**< Prime p defining GF(p) */

    /* Party state */
    mpc_party_t                 parties[MPC_MAX_PARTIES];

    /* Protocol round counter */
    uint32_t                    round;

    /* Communication buffer (simulated) */
    size_t                      msg_bytes_sent;
    size_t                      msg_bytes_received;
} mpc_instance_t;

/* ================================================================
 * L2: Core Concepts — Security & Feasibility
 * ================================================================ */

/**
 * Check if the given (n, t) configuration supports information-theoretic
 * MPC with guaranteed output delivery.
 *
 * THEOREM (Ben-Or, Goldwasser, Wigderson 1988; Chaum, Crépeau, Damgård 1988):
 *   - With private channels and broadcast: t < n/2 suffices for
 *     information-theoretic security with guaranteed output delivery.
 *   - With only private channels (no broadcast): t < n/3 is necessary
 *     and sufficient for guaranteed output delivery.
 *   - t ≥ n/2: information-theoretic MPC with fairness is impossible.
 *
 * @param n  Number of parties
 * @param t  Maximum corrupted parties
 * @param has_broadcast  Whether broadcast channel is assumed
 * @return true if info-theoretic MPC is possible
 */
bool mpc_info_theoretic_feasible(uint32_t n, uint32_t t, bool has_broadcast);

/**
 * Check if the given (n, t) configuration supports guaranteed output
 * delivery (all honest parties receive output).
 *
 * THEOREM (Cleve 1986): For t ≥ n/2, fair MPC with guaranteed output
 * delivery is impossible in the plain model, even with broadcast.
 * The best achievable is "unfair" output where the adversary can
 * abort after learning its output.
 *
 * @param n  Number of parties
 * @param t  Maximum corrupted parties
 * @return true if guaranteed output delivery is possible
 */
bool mpc_guaranteed_delivery_possible(uint32_t n, uint32_t t);

/**
 * Determine the minimal security model required given (n, t).
 *
 *   t < n/3: Information-theoretic + guaranteed delivery (CCD/BGW)
 *   t < n/2: Information-theoretic + fairness (BGW with broadcast)
 *   t < n:   Computational only (GMW/Yao)
 *   t = n-1: Computational + unfair output only
 *
 * @param n  Number of parties
 * @param t  Maximum corrupted parties
 * @param has_broadcast  Whether broadcast channel is assumed
 * @return The majority type classification
 */
mpc_majority_type_t mpc_classify_majority(uint32_t n, uint32_t t,
                                           bool has_broadcast);

/**
 * Determine the achievable output delivery type.
 *
 * @param n  Number of parties
 * @param t  Maximum corrupted parties
 * @return The best achievable output delivery type
 */
mpc_output_type_t mpc_achievable_output(uint32_t n, uint32_t t);

/**
 * Round complexity lower bound.
 *
 * THEOREM (Gennaro, Ishai, Kushilevitz, Rabin 2002):
 *   Any MPC protocol for t ≥ n/2 requires at least 2 rounds
 *   (1 round if only one party receives output).
 *
 * @param n  Number of parties
 * @param t  Maximum corrupted parties
 * @param single_output  Whether only one party receives output
 * @return Minimum number of rounds required
 */
uint32_t mpc_round_lower_bound(uint32_t n, uint32_t t, bool single_output);

/* ================================================================
 * L3: Mathematical Structures — Finite Fields
 * ================================================================ */

/**
 * Initialize a field element from a uint64_t value.
 * The value is taken modulo field_prime.
 *
 * @param out    Output field element
 * @param value  Input integer value
 * @param prime  The field prime
 */
void mpcf_from_uint64(mpc_field_element_t *out, uint64_t value,
                       const mpc_field_element_t *prime);

/**
 * Add two field elements: out = a + b (mod p)
 *
 * @param out  Output: a + b mod p
 * @param a    First operand
 * @param b    Second operand
 * @param p    Field prime
 */
void mpcf_add(mpc_field_element_t *out,
               const mpc_field_element_t *a,
               const mpc_field_element_t *b,
               const mpc_field_element_t *p);

/**
 * Subtract two field elements: out = a - b (mod p)
 *
 * @param out  Output: a - b mod p
 * @param a    First operand
 * @param b    Second operand
 * @param p    Field prime
 */
void mpcf_sub(mpc_field_element_t *out,
               const mpc_field_element_t *a,
               const mpc_field_element_t *b,
               const mpc_field_element_t *p);

/**
 * Multiply two field elements: out = a * b (mod p)
 *
 * Uses interleaved Montgomery-like modular multiplication for 256-bit
 * operands. Complexity: O(k^2) where k is the number of limbs.
 *
 * @param out  Output: a * b mod p
 * @param a    First operand
 * @param b    Second operand
 * @param p    Field prime
 */
void mpcf_mul(mpc_field_element_t *out,
               const mpc_field_element_t *a,
               const mpc_field_element_t *b,
               const mpc_field_element_t *p);

/**
 * Compute modular inverse: out = a^{-1} (mod p)
 *
 * Uses extended Euclidean algorithm on the 256-bit representation.
 * Returns false if a is 0 (no inverse exists).
 *
 * @param out  Output: a^{-1} mod p
 * @param a    Input element
 * @param p    Field prime
 * @return true if inverse exists, false if a ≡ 0 (mod p)
 */
bool mpcf_inv(mpc_field_element_t *out,
               const mpc_field_element_t *a,
               const mpc_field_element_t *p);

/**
 * Compute a^e mod p using binary exponentiation.
 *
 * @param out  Output: a^e mod p
 * @param a    Base
 * @param e    Exponent
 * @param p    Field prime
 */
void mpcf_pow(mpc_field_element_t *out,
               const mpc_field_element_t *a,
               uint64_t e,
               const mpc_field_element_t *p);

/**
 * Compare two field elements for equality.
 *
 * @param a  First element
 * @param b  Second element
 * @return true if a == b
 */
bool mpcf_eq(const mpc_field_element_t *a, const mpc_field_element_t *b);

/**
 * Check if field element is zero.
 *
 * @param a  Element to check
 * @return true if a == 0
 */
bool mpcf_is_zero(const mpc_field_element_t *a);

/**
 * Copy a field element.
 *
 * @param dst  Destination
 * @param src  Source
 */
void mpcf_copy(mpc_field_element_t *dst, const mpc_field_element_t *src);

/**
 * Generate a random field element (for testing, uses simple LCG).
 * In production, use a proper CSPRNG.
 *
 * @param out    Output random element
 * @param prime  Field prime
 * @param seed   Seed value
 */
void mpcf_random(mpc_field_element_t *out,
                  const mpc_field_element_t *prime,
                  uint64_t seed);

/**
 * Set the standard field prime (2^256 - 2^32 - 977).
 * This is the secp256k1 prime, suitable for cryptographic security.
 *
 * @param prime  Output: the standard prime
 */
void mpcf_set_standard_prime(mpc_field_element_t *prime);

/**
 * Set a small prime for educational/testing purposes.
 *
 * @param prime  Output prime
 * @param p      Small prime value (e.g., 23, 101, 1009)
 */
void mpcf_set_small_prime(mpc_field_element_t *prime, uint64_t p);

/* ================================================================
 * MPC instance lifecycle
 * ================================================================ */

/**
 * Initialize an MPC instance with the given parameters.
 *
 * This creates a protocol environment with n parties, threshold t,
 * and specified security/model parameters. All parties start active
 * and uncorrupted.
 *
 * @param inst            The instance to initialize
 * @param n               Number of parties (2 ≤ n ≤ MPC_MAX_PARTIES)
 * @param t               Corruption threshold
 * @param security        Security model
 * @param corruption      Corruption model
 * @param synchrony       Synchrony model
 * @param has_broadcast   Whether broadcast is available
 * @return true on success, false on invalid parameters
 */
bool mpc_instance_init(mpc_instance_t *inst,
                        uint32_t n,
                        uint32_t t,
                        mpc_security_model_t security,
                        mpc_corruption_model_t corruption,
                        mpc_synchrony_model_t synchrony,
                        bool has_broadcast);

/**
 * Mark a specific party as corrupted (for simulation/testing).
 *
 * @param inst      MPC instance
 * @param party_id  Party to corrupt (0-based)
 * @return true on success, false if invalid party_id
 */
bool mpc_corrupt_party(mpc_instance_t *inst, uint32_t party_id);

/**
 * Get the number of currently corrupted parties.
 *
 * @param inst  MPC instance
 * @return Number of corrupted parties
 */
uint32_t mpc_corrupted_count(const mpc_instance_t *inst);

/**
 * Verify that the corruption count does not exceed the threshold.
 * This is a protocol invariant that must hold before execution.
 *
 * @param inst  MPC instance
 * @return true if |corrupted| ≤ threshold
 */
bool mpc_verify_threshold(const mpc_instance_t *inst);

/**
 * Print a human-readable summary of the MPC instance configuration.
 *
 * @param inst  MPC instance
 */
void mpc_instance_print(const mpc_instance_t *inst);

#endif /* MPC_CORE_H */
