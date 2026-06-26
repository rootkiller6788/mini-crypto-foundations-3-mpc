/**
 * @file secret_sharing.h
 * @brief Shamir Secret Sharing — the foundational primitive for honest-majority MPC
 *
 * Secret sharing is the core building block of information-theoretic MPC.
 * A dealer distributes a secret s among n parties such that:
 *   - Any t+1 shares can reconstruct s (t-privacy threshold)
 *   - Any ≤ t shares reveal no information about s (information-theoretic)
 *
 * This implements Shamir's threshold scheme over GF(p) using polynomial
 * evaluation and Lagrange interpolation.
 *
 * Reference: Shamir, A. (1979). "How to Share a Secret." CACM.
 *
 * Knowledge Coverage:
 *   L1: (t,n)-threshold secret sharing definition
 *   L2: Perfect secrecy, share size bound (|share| ≥ |secret|)
 *   L3: Polynomial rings over finite fields, Lagrange basis
 *   L4: Shamir's correctness & privacy theorems
 *   L5: Share generation, Lagrange reconstruction, degree reduction
 */

#ifndef SECRET_SHARING_H
#define SECRET_SHARING_H

#include "mpc_core.h"
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* Maximum degree for secret sharing polynomials */
#define SS_MAX_DEGREE  (MPC_MAX_PARTIES - 1)

/**
 * A single share in Shamir's scheme.
 *
 * A share is a point (x_i, y_i) on the polynomial P(x) of degree t,
 * where P(0) = secret. The x-coordinates are public and distinct
 * non-zero field elements (typically x_i = i+1 for party i).
 */
typedef struct {
    mpc_field_element_t x;  /**< Public evaluation point */
    mpc_field_element_t y;  /**< Private share value = P(x) */
    uint32_t            owner_id;  /**< Party that holds this share */
} mpc_share_t;

/**
 * A set of shares for reconstruction.
 *
 * For a (t, n)-threshold scheme, reconstruction requires
 * at least t+1 shares. The reconstruction is unique.
 */
typedef struct {
    mpc_share_t  shares[MPC_MAX_PARTIES];
    uint32_t     count;         /**< Number of shares in this set */
    uint32_t     threshold;     /**< t: minimum shares needed minus 1 */
} mpc_share_set_t;

/**
 * Lagrange interpolation coefficients.
 *
 * For a set of points {(x_i, y_i)}, the Lagrange coefficient λ_i
 * is defined as:
 *   λ_i = Π_{j≠i} (0 - x_j) / (x_i - x_j)   (mod p)
 *
 * Then: P(0) = Σ_i λ_i · y_i  (mod p)
 */
typedef struct {
    mpc_field_element_t coefficients[MPC_MAX_PARTIES];
    uint32_t            count;      /**< Number of coefficients */
    mpc_field_element_t prime;      /**< Field prime */
} mpc_lagrange_coeffs_t;

/* ================================================================
 * L1: Core Definitions — Shamir Secret Sharing
 * ================================================================ */

/**
 * Distribute a secret using Shamir's (t, n)-threshold scheme.
 *
 * Generates a random polynomial P(x) of degree t where P(0) = secret,
 * then evaluates P(x) at n distinct non-zero points to create shares.
 *
 * Information-theoretic security guarantee:
 *   H(secret | any t shares) = H(secret)    (perfect secrecy)
 *   H(secret | t+1 shares) = 0              (full reconstruction)
 *
 * THEOREM (Shamir 1979): For any finite field GF(q) with q > n, the
 * (t, n)-threshold secret sharing scheme is perfectly secure against
 * t colluding parties.
 *
 * @param shares      Output: array of n shares
 * @param secret      The secret to share
 * @param n           Total number of parties (shares)
 * @param t           Threshold: t+1 shares needed to reconstruct
 * @param prime       Field prime (must be > n)
 * @param seed        Random seed for polynomial coefficients
 * @return true on success
 */
bool ss_shamir_share(mpc_share_t shares[],
                      const mpc_field_element_t *secret,
                      uint32_t n,
                      uint32_t t,
                      const mpc_field_element_t *prime,
                      uint64_t seed);

/**
 * Reconstruct a secret from shares using Lagrange interpolation.
 *
 * Requires at least t+1 valid shares from distinct parties.
 * The reconstruction is information-theoretically unique:
 * for any two sets of t+1 shares that agree on the polynomial,
 * they will reconstruct the same secret.
 *
 * THEOREM (Lagrange Interpolation): Given t+1 distinct points
 * (x_i, y_i), there exists a unique polynomial P of degree ≤ t
 * such that P(x_i) = y_i for all i, and
 *   P(x) = Σ_i y_i · Π_{j≠i} (x - x_j)/(x_i - x_j)
 *
 * @param secret  Output: reconstructed secret
 * @param shares  Set of shares (at least t+1)
 * @param prime   Field prime
 * @return true if reconstruction succeeds
 */
bool ss_shamir_reconstruct(mpc_field_element_t *secret,
                            const mpc_share_set_t *shares,
                            const mpc_field_element_t *prime);

/* ================================================================
 * L2: Core Concepts — Information-Theoretic Security Properties
 * ================================================================ */

/**
 * Verify that shares satisfy the threshold properties.
 *
 * Checks:
 *   1. All shares have distinct x-coordinates
 *   2. All x-coordinates are non-zero
 *   3. The polynomial degree is consistent with threshold t
 *   4. All shares from the same set lie on a polynomial of degree ≤ t
 *
 * THEOREM (Correctness): For any distinct x_0, ..., x_t ∈ GF(p)\{0\}
 * and any y_0, ..., y_t ∈ GF(p), there exists a unique polynomial P
 * of degree ≤ t with P(x_i) = y_i.
 *
 * @param shares  Set of shares to verify
 * @param prime   Field prime
 * @return true if shares are consistent
 */
bool ss_verify_shares(const mpc_share_set_t *shares,
                       const mpc_field_element_t *prime);

/**
 * Compute the entropy of the secret given a set of shares.
 *
 * Returns a value proportional to min(1, (|shares| ≤ t ? 1 : 0)).
 * When |shares| ≤ t, the secret has full entropy (perfect secrecy).
 * When |shares| > t, the entropy is zero (secret is determined).
 *
 * This embodies the information-theoretic security guarantee:
 *   I(secret; shares) = 0 when |shares| ≤ t
 *
 * @param shares    Set of known shares
 * @param threshold t value
 * @return 1 if secret is perfectly hidden, 0 if determined
 */
int ss_privacy_guarantee(const mpc_share_set_t *shares, uint32_t threshold);

/* ================================================================
 * L3: Mathematical Structures — Polynomial Operations
 * ================================================================ */

/**
 * Evaluate a polynomial P(x) = Σ_{i=0}^{t} coeffs[i] · x^i at a point.
 *
 * Uses Horner's method: (((c_t·x + c_{t-1})·x + ...) + c_0
 * Complexity: O(t) field multiplications.
 *
 * @param result  Output: P(x)
 * @param coeffs  Polynomial coefficients (coeffs[i] = coefficient of x^i)
 * @param deg     Degree of polynomial t
 * @param x       Evaluation point
 * @param prime   Field prime
 */
void ss_poly_eval(mpc_field_element_t *result,
                   const mpc_field_element_t *coeffs,
                   uint32_t deg,
                   const mpc_field_element_t *x,
                   const mpc_field_element_t *prime);

/**
 * Add two polynomials: C(x) = A(x) + B(x)
 *
 * Addition of shares corresponds to addition of secrets:
 * If share_i^A = A(i) and share_i^B = B(i), then
 * share_i^A + share_i^B = (A+B)(i), which is a valid share of secret_A + secret_B.
 *
 * This linear homomorphism is the foundation of arithmetic MPC.
 *
 * @param result  Output polynomial coefficients
 * @param a       First polynomial coefficients
 * @param b       Second polynomial coefficients
 * @param deg_a   Degree of A
 * @param deg_b   Degree of B
 * @param prime   Field prime
 * @return Degree of the result polynomial (max(deg_a, deg_b))
 */
uint32_t ss_poly_add(mpc_field_element_t *result,
                      const mpc_field_element_t *a, uint32_t deg_a,
                      const mpc_field_element_t *b, uint32_t deg_b,
                      const mpc_field_element_t *prime);

/**
 * Multiply two polynomials: C(x) = A(x) × B(x)
 *
 * Multiplication is the key challenge in MPC: multiplying two
 * degree-t polynomials produces a degree-2t polynomial.
 * This requires degree reduction, which is the core technique
 * in BGW/CCD protocols.
 *
 * Complexity: O(deg_a · deg_b) field operations.
 *
 * @param result  Output polynomial coefficients (must have space for deg_a+deg_b+1)
 * @param a       First polynomial coefficients
 * @param deg_a   Degree of A
 * @param b       Second polynomial coefficients
 * @param deg_b   Degree of B
 * @param prime   Field prime
 * @return Degree of the result polynomial (deg_a + deg_b), or 0 if overflow
 */
uint32_t ss_poly_mul(mpc_field_element_t *result,
                      const mpc_field_element_t *a, uint32_t deg_a,
                      const mpc_field_element_t *b, uint32_t deg_b,
                      const mpc_field_element_t *prime);

/**
 * Compute Lagrange basis coefficients for reconstruction at 0.
 *
 * For a set of t+1 distinct non-zero points {x_0, ..., x_t}:
 *   λ_i = Π_{j≠i} (0 - x_j) / (x_i - x_j)   (mod p)
 *
 * These coefficients are public — they depend only on the x-coordinates,
 * not on the secret shares. Any party can precompute them.
 *
 * @param coeffs    Output: Lagrange coefficients λ_i
 * @param xs        x-coordinates of the shares
 * @param count     Number of x-coordinates (should be t+1)
 * @param is_zero   True to interpolate at 0, false at x=0
 * @param prime     Field prime
 * @return true on success
 */
bool ss_lagrange_coefficients(mpc_lagrange_coeffs_t *coeffs,
                               const mpc_field_element_t *xs,
                               uint32_t count,
                               bool is_zero,
                               const mpc_field_element_t *prime);

/* ================================================================
 * Additive Secret Sharing (for dishonest majority)
 * ================================================================ */

/**
 * Additive secret sharing: split secret s into n random shares
 * such that s = Σ_i share_i (mod p).
 *
 * Unlike Shamir sharing, additive sharing has no threshold —
 * ALL shares are needed for reconstruction. This is the natural
 * secret sharing for dishonest majority where any subset of
 * up to n-1 parties may be corrupted.
 *
 * Information-theoretic security: any n-1 shares reveal nothing.
 *
 * @param shares   Output: n additive shares
 * @param secret   The secret to share
 * @param n        Number of shares
 * @param prime    Field prime
 * @param seed     Random seed
 */
void ss_additive_share(mpc_field_element_t shares[],
                        const mpc_field_element_t *secret,
                        uint32_t n,
                        const mpc_field_element_t *prime,
                        uint64_t seed);

/**
 * Reconstruct from additive shares: s = Σ_i share_i (mod p)
 *
 * @param secret  Output: reconstructed secret
 * @param shares  Additive shares
 * @param n       Number of shares
 * @param prime   Field prime
 */
void ss_additive_reconstruct(mpc_field_element_t *secret,
                              const mpc_field_element_t *shares,
                              uint32_t n,
                              const mpc_field_element_t *prime);

/* ================================================================
 * Replicated Secret Sharing
 * ================================================================ */

/**
 * Replicated secret sharing for 3-party honest majority.
 *
 * In the 3-party setting, a secret s is split as s = r_1 + r_2 + r_3
 * where each party holds two of the three random values:
 *   P1: (r_1, r_2)
 *   P2: (r_2, r_3)
 *   P3: (r_3, r_1)
 *
 * Any 2 parties can reconstruct (honest majority).
 * Any single party learns nothing (information-theoretic privacy).
 *
 * This is the basis for efficient 3-party MPC (Araki et al. 2016,
 * Mohassel & Zhang 2017).
 *
 * @param shares  Output: shares[3][2] — for each party, their two components
 * @param secret  The secret to share
 * @param prime   Field prime
 * @param seed    Random seed
 */
void ss_replicated_share_3pc(mpc_field_element_t shares[3][2],
                              const mpc_field_element_t *secret,
                              const mpc_field_element_t *prime,
                              uint64_t seed);

/**
 * Reconstruct from replicated shares (3-party).
 *
 * @param secret  Output: reconstructed secret
 * @param shares  Replicated shares from any 2 parties
 * @param prime   Field prime
 */
void ss_replicated_reconstruct_3pc(mpc_field_element_t *secret,
                                    const mpc_field_element_t shares[3][2],
                                    const mpc_field_element_t *prime);

#endif /* SECRET_SHARING_H */
