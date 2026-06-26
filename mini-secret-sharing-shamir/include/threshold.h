/*
 * threshold.h -- Threshold Access Structures & General Secret Sharing
 *
 * L1 Definitions:
 *   Access Structure (Gamma): A collection of qualified subsets of
 *   participants, closed under superset (monotone).
 *
 *   (t,n)-Threshold: Gamma = {A subseteq P : |A| >= t}
 *   The simplest and most widely used access structure.
 *
 *   Perfect Secret Sharing: For all qualified sets A in Gamma,
 *   H(S | shares_A) = 0 (complete reconstruction), and for all
 *   unqualified sets B not in Gamma, H(S | shares_B) = H(S)
 *   (perfect secrecy, no information leaked).
 *
 * L2 Core Concepts:
 *   - Monotone access structures: if A is qualified and A subseteq B, then B is.
 *   - Minimal qualified sets: the basis of the access structure.
 *   - Ito-Nishizeki-Saito (INS) construction: general access structure
 *     from threshold schemes for each minimal set.
 *   - Linear Secret Sharing Schemes (LSSS): matrix-based formulation.
 *
 * Reference:
 *   Benaloh & Leichter. "Generalized Secret Sharing and Monotone Functions"
 *     CRYPTO 1988.
 *   Ito, Nishizeki, Saito. "Secret Sharing Scheme Realizing General
 *     Access Structure" GLOBECOM 1987.
 *   Karchmer & Wigderson. "On Span Programs" STOC 1993.
 *
 * Courses: MIT 6.876, Stanford CS355, CMU 15-855
 */

#ifndef THRESHOLD_H
#define THRESHOLD_H

#include "gf_poly.h"
#include "shamir.h"

/* ================================================================
 * (t,n)-Threshold Access Structure
 * ================================================================ */

/* Check if a set of participants (indices) is qualified.
 * For (t,n)-threshold: qualified if size >= t.
 */
bool threshold_is_qualified(int* participant_indices, int n_provided, int t);

/* Enumerate all minimal qualified sets of size exactly t from n.
 * Returns number of such sets: C(n, t).
 */
int threshold_count_minimal_sets(int n, int t);

/* Generate all combinations of t indices from {1..n}.
 * Returns array of n_combinations * t indices (flattened).
 * Caller must free.
 */
int* threshold_generate_combinations(int n, int t, int* n_combinations);

/* ================================================================
 * General Access Structures
 * ================================================================ */

/* Representation of a monotone access structure.
 * Stored as the collection of minimal qualified sets (the basis).
 * All supersets of these minimal sets are qualified.
 */
typedef struct {
    int   n_participants;     /* total number of participants */
    int   n_minimal_sets;     /* number of minimal qualified sets */
    int** minimal_sets;       /* array of minimal sets (variable lengths) */
    int*  minimal_set_sizes;  /* size of each minimal set */
} AccessStructure;

/* Create an access structure from minimal qualified sets. */
AccessStructure* as_create(int n_participants, int n_minimal_sets,
                            int** minimal_sets, int* sizes);
void as_free(AccessStructure* as);

/* Check if a given set of participants is qualified under Gamma. */
bool as_is_qualified(const AccessStructure* gamma, int* participants, int n);

/* Check if access structure is monotone.
 * For every qualified set A, every superset B >= A must also be qualified.
 */
bool as_is_monotone(const AccessStructure* gamma);

/* Get the threshold of an access structure (if it is a threshold structure).
 * Returns -1 if not a pure threshold structure.
 */
int as_get_threshold(const AccessStructure* gamma);

/* ================================================================
 * Ito-Nishizeki-Saito (INS) Construction
 *
 * Converts any monotone access structure to a secret sharing scheme
 * by independently sharing the secret for each minimal qualified set
 * using a (|A|, |A|)-threshold scheme, then distributing.
 *
 * Share size can be exponential in n for general structures.
 * ================================================================ */

/* INS share for a participant: collection of sub-shares from each
 * minimal set they belong to.
 */
typedef struct {
    int     n_subshares;
    Share*  subshares;      /* one for each minimal set containing this participant */
    int*    set_ids;        /* which minimal set each subshare corresponds to */
} INSShare;

/* Create secret sharing for general access structure using INS.
 * Returns array of INSShare (one per participant).
 *
 * Complexity: O(n * N) where N = sum of minimal set sizes.
 * Share size: sum_{A in minimal_sets} 1 = |minimal_sets|.
 * This is exponential for some access structures (e.g., majority).
 */
INSShare* ins_deal(const AccessStructure* gamma, GFElem secret, GFPrime p);

/* Reconstruct secret from INS shares using any qualified set. */
GFElem ins_reconstruct(const AccessStructure* gamma, INSShare* shares,
                        int* participant_indices, int n_present, GFPrime p);

/* Free INS shares */
void ins_free_shares(INSShare* shares, int n);

/* ================================================================
 * Linear Secret Sharing Schemes (LSSS)
 *
 * An LSSS is defined by a share-generating matrix M of size d x e
 * over the field. The secret is s = <rho, v> where rho is the
 * target vector (usually (1,0,...,0)) and v is the randomness vector.
 * Shares are M_i * v for each row/participant.
 *
 * LSSS generalizes Shamir: the share-generating matrix is the
 * Vandermonde matrix evaluated at evaluation points.
 *
 * Reference: Karchmer & Wigderson (STOC 1993), Beimel (1996)
 * ================================================================ */

typedef struct {
    int      n_rows;        /* number of shares (participants) */
    int      n_cols;        /* number of randomness variables */
    GFElem** matrix;        /* M: n_rows x n_cols */
    GFElem*  target;        /* rho: length n_cols, target vector */
    GFPrime  prime;
} LSSS;

/* Create LSSS from Shamir (t,n) parameters.
 * The matrix M is the Vandermonde matrix:
 *   M[i][j] = x_i^j for j = 0, ..., t-1.
 * The target vector is rho = (1, 0, ..., 0) to extract constant term.
 *
 * Complexity: O(n * t).
 */
LSSS* lsss_from_shamir(int t, int n, GFPrime p, const GFElem* xs);

/* Create LSSS for general monotone access structure using
 * monotone span program (MSP) construction.
 */
LSSS* lsss_from_access_structure(const AccessStructure* gamma, GFPrime p);

/* Generate shares using LSSS.
 * Given random vector r (or secret s = first component of result
 * of matrix-vector multiply), produce shares.
 */
Share* lsss_deal(const LSSS* msp, GFElem secret);

/* Reconstruct secret from a qualified set of LSSS shares.
 * Finds recombination vector lambda such that sum lambda_i * share_i = s.
 */
GFElem lsss_reconstruct(const LSSS* msp, const Share* shares,
                         int* participant_indices, int n_present);

void lsss_free(LSSS* msp);

/* ================================================================
 * Access Structure Operations
 * ================================================================ */

/* Dual access structure: Gamma* = {A : complement of A not in Gamma}.
 * Used in monotone circuit lower bounds and complexity theory.
 */
AccessStructure* as_dual(const AccessStructure* gamma);

/* Check if two access structures are equivalent */
bool as_equivalent(const AccessStructure* a, const AccessStructure* b);

/* Product (AND) of two access structures on disjoint participant sets.
 * A set is qualified in Gamma1 AND Gamma2 iff it is qualified in both
 * when restricting to the respective participant sets.
 */
AccessStructure* as_product(const AccessStructure* g1,
                             const AccessStructure* g2);

/* Sum (OR) of two access structures on the same participant set.
 * A set is qualified in Gamma1 OR Gamma2 iff it is qualified in either.
 */
AccessStructure* as_sum(const AccessStructure* g1,
                         const AccessStructure* g2);

/* Print access structure */
void as_print(const AccessStructure* gamma);

/* ================================================================
 * Hierarchy & Composition
 * ================================================================ */

/* Hierarchical threshold scheme: participants are divided into levels.
 * A set is qualified if it contains enough participants from each level.
 *
 * E.g., a (t1, n1; t2, n2) 2-level scheme: need t1 from level 1
 * AND t2 from level 2.
 *
 * This is a special case of threshold with disjoint groups (Tassa 1999).
 */
typedef struct {
    int* thresholds;     /* t_i for each level */
    int* group_sizes;    /* n_i for each level */
    int  n_levels;
} HierarchicalStructure;

bool hierarchical_is_qualified(const HierarchicalStructure* hs,
                                int* level_participants, int* counts);

#endif /* THRESHOLD_H */
