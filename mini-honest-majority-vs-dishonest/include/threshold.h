/**
 * @file threshold.h
 * @brief Threshold Cryptography — bridging secret sharing and MPC
 *
 * Threshold cryptography distributes cryptographic operations among
 * parties such that a threshold of them must cooperate. This extends
 * secret sharing from passive (store secret) to active (use secret
 * without reconstructing).
 *
 * Core Primitives:
 *   - Threshold Signatures: t+1 of n parties jointly sign
 *   - Threshold Decryption: t+1 of n parties jointly decrypt
 *   - Distributed Key Generation (DKG): jointly generate keys
 *   - Proactive Secret Sharing: periodically refresh shares
 *
 * References:
 *   - Desmedt & Frankel (1989): Threshold cryptosystems
 *   - Gennaro, Jarecki, Krawczyk, Rabin (1999): Secure DKG
 *   - Herzberg, Jarecki, Krawczyk, Yung (1995): Proactive SS
 *
 * Knowledge Coverage:
 *   L5: Threshold signing, DKG, share refresh
 *   L7: Applications — distributed PKI, blockchain validators
 *   L8: Proactive security, mobile adversary model
 */

#ifndef THRESHOLD_H
#define THRESHOLD_H

#include "mpc_core.h"
#include "secret_sharing.h"
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* ================================================================
 * Distributed Key Generation (DKG)
 * ================================================================ */

/**
 * DKG protocol state.
 *
 * DKG allows n parties to jointly generate a public/private key pair
 * where the private key is (t, n)-shared among them. No single party
 * ever knows the full private key.
 *
 * Protocol (Gennaro et al. 1999, simplified):
 *   1. Each party i picks a random secret s_i and shares it via VSS
 *   2. The joint secret is S = Σ s_i (mod p) (unknown to anyone)
 *   3. Each party's share is the sum of received shares: share_i = Σ s_{j}(i)
 *   4. The public key is g^S = Π g^{s_i} (computed from commitments)
 */
typedef struct {
    mpc_instance_t     mpc;              /**< MPC configuration */
    mpc_share_t        shares[MPC_MAX_PARTIES];  /**< Shares of the joint secret */
    mpc_field_element_t public_key;      /**< Public key (or group element) */
    mpc_field_element_t private_share[MPC_MAX_PARTIES]; /**< Per-party shares */
    uint32_t           threshold;        /**< t: threshold */
    bool               key_generated;    /**< Whether DKG completed */
} dkg_instance_t;

/**
 * Initialize DKG with MPC parameters.
 *
 * @param dkg   DKG instance
 * @param inst  MPC instance
 * @return true on success
 */
bool dkg_init(dkg_instance_t *dkg, const mpc_instance_t *inst);

/**
 * Run the DKG protocol.
 *
 * Each party contributes randomness to the joint key. After completion:
 *   - All parties agree on the public key
 *   - Each party i holds a share of the private key
 *   - No party knows the full private key
 *
 * Communication: O(n²) messages (each party sends VSS to all others).
 *
 * @param dkg   DKG instance
 * @param seed  Random seed per party (use party_id-seeded values)
 * @return true on success
 */
bool dkg_generate(dkg_instance_t *dkg, uint64_t seed);

/**
 * Get the public key after DKG.
 *
 * @param dkg  DKG instance
 * @param pk   Output: public key
 */
void dkg_get_public_key(const dkg_instance_t *dkg,
                         mpc_field_element_t *pk);

/**
 * Get party i's share of the private key.
 *
 * @param dkg      DKG instance
 * @param party_id Party index
 * @param share    Output: private key share
 * @return true if party_id is valid
 */
bool dkg_get_share(const dkg_instance_t *dkg,
                    uint32_t party_id,
                    mpc_field_element_t *share);

/* ================================================================
 * Threshold Signatures (Simplified Schnorr-style)
 * ================================================================ */

/**
 * Threshold signature protocol state.
 *
 * Implements a (t, n)-threshold Schnorr-like signature scheme where
 * t+1 parties must cooperate to produce a valid signature, but
 * any t or fewer learn nothing.
 */
typedef struct {
    dkg_instance_t   dkg;               /**< DKG key material */
    mpc_field_element_t r;              /**< Ephemeral randomness (shared) */
    mpc_field_element_t signature_r;    /**< Signature component R */
    mpc_field_element_t signature_s;    /**< Signature component s */
} threshold_sig_t;

/**
 * Initialize threshold signing with DKG keys.
 *
 * @param tsig  Threshold signature instance
 * @param dkg   Completed DKG instance
 * @return true on success
 */
bool thresh_sig_init(threshold_sig_t *tsig, const dkg_instance_t *dkg);

/**
 * Generate threshold signature shares.
 *
 * Each party i produces a signature share σ_i. Any t+1 shares can
 * be combined into a valid signature. Fewer than t+1 reveal nothing
 * about the private key or other shares.
 *
 * Protocol:
 *   1. Parties jointly generate random r (using DKG-like process)
 *   2. Compute R = g^r (public from commitments)
 *   3. Each party i computes s_i = r + H(R, m) · sk_i  (mod q)
 *   4. Lagrange interpolation combines s_i shares into full signature
 *
 * THEOREM (Threshold Schnorr): The threshold signature scheme is
 * existentially unforgeable against t corruptions under the discrete
 * logarithm assumption in the random oracle model.
 *
 * @param tsig       Threshold signing state
 * @param message_hash  Hash of the message to sign
 * @param party_id   Which party is generating the share
 * @param share_out  Output: signature share
 * @param prime      Group order
 * @return true on success
 */
bool thresh_sig_generate_share(threshold_sig_t *tsig,
                                const mpc_field_element_t *message_hash,
                                uint32_t party_id,
                                mpc_field_element_t *share_out,
                                const mpc_field_element_t *prime);

/**
 * Combine t+1 signature shares into a full signature.
 *
 * Uses Lagrange interpolation to reconstruct the joint signature
 * from partial signature shares. The full signature (R, s) can be
 * verified against the joint public key.
 *
 * THEOREM (Correctness): Lagrange combination of t+1 valid signature
 * shares produces a valid signature under the joint public key.
 *
 * @param tsig       Threshold signing state
 * @param sig_shares Array of t+1 signature shares
 * @param share_x    x-coordinates of the shares
 * @param n_shares   Number of shares (should be t+1)
 * @param signature_r  Output: R component
 * @param signature_s  Output: s component
 * @param prime      Group order
 * @return true if signature combination succeeds
 */
bool thresh_sig_combine(threshold_sig_t *tsig,
                         const mpc_field_element_t *sig_shares,
                         const mpc_field_element_t *share_x,
                         uint32_t n_shares,
                         mpc_field_element_t *signature_r,
                         mpc_field_element_t *signature_s,
                         const mpc_field_element_t *prime);

/**
 * Verify a threshold signature.
 *
 * @param signature_r  R component
 * @param signature_s  s component
 * @param message_hash Hash of the message
 * @param public_key   Joint public key
 * @param prime        Group order
 * @return true if signature is valid
 */
bool thresh_sig_verify(const mpc_field_element_t *signature_r,
                        const mpc_field_element_t *signature_s,
                        const mpc_field_element_t *message_hash,
                        const mpc_field_element_t *public_key,
                        const mpc_field_element_t *prime);

/* ================================================================
 * Proactive Secret Sharing (Mobile Adversary Defense)
 * ================================================================ */

/**
 * Proactive secret sharing state.
 *
 * In the mobile adversary model (Ostrovsky & Yung 1991), the adversary
 * can corrupt different parties over time but can never corrupt more
 * than t at any single instant. Proactive secret sharing periodically
 * "refreshes" shares without changing the underlying secret, rendering
 * old shares useless.
 *
 * This is critical for long-lived MPC systems (e.g., certificate
 * authorities, blockchain validators).
 */
typedef struct {
    mpc_share_t  shares[MPC_MAX_PARTIES];  /**< Current shares */
    uint32_t     num_parties;              /**< Number of parties */
    uint32_t     threshold;                /**< Degree t */
    uint32_t     epoch;                    /**< Current refresh epoch */
    mpc_field_element_t secret;           /**< Shared secret (for verification) */
    mpc_field_element_t prime;            /**< Field prime */
} proactive_ss_t;

/**
 * Initialize proactive secret sharing.
 *
 * @param pss     Proactive SS instance
 * @param secret  Secret to share
 * @param n       Number of parties
 * @param t       Threshold
 * @param prime   Field prime
 * @param seed    Random seed
 * @return true on success
 */
bool proactive_init(proactive_ss_t *pss,
                     const mpc_field_element_t *secret,
                     uint32_t n, uint32_t t,
                     const mpc_field_element_t *prime,
                     uint64_t seed);

/**
 * Refresh shares: generate new random polynomial Q where Q(0)=0,
 * add to existing polynomial: P'(x) = P(x) + Q(x).
 *
 * After refresh:
 *   - Each party i's new share = old_share_i + Q(i) (mod p)
 *   - Secret unchanged: P'(0) = P(0) + Q(0) = secret + 0 = secret
 *   - Old shares are independent of new shares (perfect security)
 *
 * Communication: O(n²) (each party distributes Q-shares to neighbors).
 *
 * @param pss   Proactive SS instance
 * @param seed  Random seed for refresh polynomial
 * @return true on success
 */
bool proactive_refresh(proactive_ss_t *pss, uint64_t seed);

/**
 * Recover a party's share after corruption (mobile adversary model).
 *
 * In proactive security, a corrupted party may need its share rebuilt
 * after it's been "healed." The other parties (at least t+1) cooperate
 * to reconstruct the lost share without revealing their own.
 *
 * Protocol: Each of t+1 uncorrupted parties sends a Lagrange-weighted
 * share fragment to the recovering party, who sums them to obtain
 * its share.
 *
 * @param pss       Proactive SS instance
 * @param target_id Party to recover
 * @param helpers   Array of helper party IDs (at least t+1)
 * @param n_helpers Number of helpers
 * @return true if recovery succeeded
 */
bool proactive_recover_share(proactive_ss_t *pss,
                              uint32_t target_id,
                              const uint32_t *helpers,
                              uint32_t n_helpers);

/**
 * Get the current epoch number.
 *
 * @param pss  Proactive SS instance
 * @return Current epoch (number of refreshes performed)
 */
uint32_t proactive_get_epoch(const proactive_ss_t *pss);

/**
 * Verify that shares are consistent with each other and the secret.
 *
 * @param pss  Proactive SS instance
 * @return true if all shares are consistent
 */
bool proactive_verify(const proactive_ss_t *pss);

/* ================================================================
 * Threshold Decryption (ElGamal-style)
 * ================================================================ */

/**
 * Threshold ElGamal decryption share.
 */
typedef struct {
    mpc_field_element_t ciphertext_c1;   /**< g^r */
    mpc_field_element_t ciphertext_c2;   /**< m · h^r */
    mpc_field_element_t dec_share;       /**< Partial decryption: c1^{sk_i} */
    uint32_t            party_id;        /**< Party producing this share */
    bool                is_valid;        /**< Whether this share is verified */
} thresh_dec_share_t;

/**
 * Generate a partial decryption share.
 *
 * Party i computes: d_i = c1^{sk_i} (mod p)
 * where sk_i is party i's share of the private key.
 *
 * @param share_out  Output: decryption share
 * @param c1         First ciphertext component (g^r)
 * @param private_share  Party's private key share
 * @param party_id   Party ID
 * @param prime      Field prime
 */
void thresh_dec_generate_share(thresh_dec_share_t *share_out,
                                const mpc_field_element_t *c1,
                                const mpc_field_element_t *private_share,
                                uint32_t party_id,
                                const mpc_field_element_t *prime);

/**
 * Combine t+1 decryption shares to recover the plaintext.
 *
 * Uses Lagrange coefficients in the exponent:
 *   g^{sk·r} = Π_i (d_i)^{λ_i}  (mod p)
 *   m = c2 / g^{sk·r} = c2 · (g^{sk·r})^{-1}  (mod p)
 *
 * @param plaintext  Output: decrypted message
 * @param c2         Second ciphertext component
 * @param shares     Array of t+1 decryption shares
 * @param n_shares   Number of shares
 * @param prime      Field prime
 * @return true if decryption succeeds
 */
bool thresh_dec_combine(mpc_field_element_t *plaintext,
                         const mpc_field_element_t *c2,
                         const thresh_dec_share_t *shares,
                         uint32_t n_shares,
                         const mpc_field_element_t *prime);

/* ================================================================
 * Threshold Security Analysis (L4)
 * ================================================================ */

/**
 * Compute the adversary's advantage in guessing the shared secret
 * given k < t+1 shares.
 *
 * For Shamir secret sharing: advantage = 0 (perfect security)
 * For computationally hiding commitments: negligible advantage
 *
 * @param k_shares      Number of shares adversary has
 * @param threshold     Minimum shares needed
 * @param field_bits    Size of field in bits
 * @return Adversary advantage (0 for IT, ~2^{-field_bits} for comp)
 */
double threshold_adversary_advantage(uint32_t k_shares,
                                      uint32_t threshold,
                                      uint32_t field_bits);

/**
 * Check if a threshold configuration is secure against the given
 * number of corruptions.
 *
 * Returns security level:
 *   0 = insecure (k ≥ threshold)
 *   1 = computationally secure (k = threshold - 1, small field)
 *   2 = information-theoretically secure (k < threshold)
 *
 * @param k          Number of corrupted shares
 * @param threshold  Minimum shares needed
 * @return Security level (0-2)
 */
int threshold_security_level(uint32_t k, uint32_t threshold);

#endif /* THRESHOLD_H */
