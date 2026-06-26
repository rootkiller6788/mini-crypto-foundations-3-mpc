#!/usr/bin/env python3
"""Generate all source files for mini-secret-sharing-shamir."""
import os

BASE = os.path.dirname(os.path.abspath(__file__))

def write_file(relpath, content):
    path = os.path.join(BASE, relpath)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    lines = content.count("\n")
    print(f"  {relpath}: {lines} lines")

# ================================================================
# HEADER: lagrange.h
# ================================================================
write_file("include/lagrange.h", """/*
 * lagrange.h -- Lagrange Interpolation over Finite Fields
 *
 * L3 Mathematical Structure:
 *   Lagrange interpolation reconstructs a degree-(t-1) polynomial from
 *   t distinct points (x_i, y_i) over a field F. The interpolating
 *   polynomial is unique.
 *
 * L4 Fundamental Theorem (Lagrange 1795):
 *   Given t distinct points (x_i, y_i) over a field F, there exists a
 *   unique polynomial P(x) of degree <= t-1 such that P(x_i) = y_i
 *   for all i = 0, ..., t-1.
 *
 *   Lagrange form:
 *     P(x) = sum_{j=0}^{t-1} y_j * L_j(x)
 *   where
 *     L_j(x) = product_{k != j} (x - x_k) / (x_j - x_k)
 *
 * This is the mathematical foundation of Shamir secret sharing.
 *
 * Reference:
 *   Lagrange, J.L. "Lecons elementaires sur les mathematiques" (1795)
 *   Berrut & Trefethen. "Barycentric Lagrange Interpolation" SIAM Rev. 2004
 *
 * Courses: MIT 6.875, Stanford CS355, CMU 15-855
 */

#ifndef LAGRANGE_H
#define LAGRANGE_H

#include "gf_poly.h"

/* ================================================================
 * Basic Lagrange Interpolation
 * ================================================================ */

/* Reconstruct polynomial from t points (x_i, y_i) using standard
 * Lagrange interpolation.
 *
 * Complexity: O(t^2) -- t Lagrange polynomials, each requiring t products.
 *
 * Returns polynomial P(x) such that P(x_i) = y_i for all i.
 */
GFPoly* lagrange_interpolate(const GFElem* xs, const GFElem* ys,
                              int t, GFPrime p);

/* Evaluate the Lagrange interpolant at a single point x.
 * Does NOT construct the full polynomial -- computes P(x) directly.
 *
 * P(x) = sum_{j} y_j * product_{k != j} (x - x_k)/(x_j - x_k)
 *
 * Complexity: O(t^2).
 * Memory: O(1) -- no intermediate data structures allocated.
 *
 * This is the most common operation in Shamir reconstruction since
 * we only need P(0) to recover the secret.
 */
GFElem lagrange_eval_at(const GFElem* xs, const GFElem* ys,
                         int t, GFElem x, GFPrime p);

/* ================================================================
 * Barycentric Formula
 *
 * The barycentric formula separates the interpolation into:
 *   - Node-dependent weights w_j (precomputed once)
 *   - Value-dependent sum (computed per evaluation)
 *
 * First barycentric form:
 *   P(x) = l(x) * sum_j w_j*y_j / (x - x_j)
 *   where l(x) = product_k (x - x_k), w_j = 1 / product_{k!=j} (x_j - x_k)
 *
 * Second (simplified) barycentric form (for x not equal to any x_j):
 *   P(x) = sum_j (w_j/(x-x_j))*y_j / sum_j w_j/(x-x_j)
 *
 * This is numerically stable and efficient for repeated evaluations
 * at different x values with the same interpolation nodes.
 *
 * Reference: Berrut & Trefethen (2004)
 * ================================================================ */

/* Precompute barycentric weights w_j for the given nodes.
 * w_j = 1 / product_{k != j} (x_j - x_k)
 *
 * Complexity: O(t^2).
 * These weights can be cached and reused for many evaluations.
 */
GFElem* barycentric_weights_precompute(const GFElem* xs, int t, GFPrime p);

/* Evaluate P(x) using precomputed barycentric weights.
 * Uses the simplified barycentric form (valid when x != x_i for all i).
 *
 * Complexity: O(t) per evaluation -- much faster than O(t^2) for each call.
 */
GFElem barycentric_eval(const GFElem* xs, const GFElem* ys, int t,
                         const GFElem* weights, GFElem x, GFPrime p);

/* Update barycentric weights when adding a new interpolation point.
 * This enables incremental interpolation without recomputing all weights.
 *
 * Given existing weights for t nodes, compute new weights for t+1 nodes.
 * Complexity: O(t) per added point.
 */
void barycentric_weights_add_point(GFElem* old_weights, int t,
                                    GFElem new_x, GFElem* new_weights,
                                    GFPrime p);

/* ================================================================
 * Newton Interpolation (Divided Differences)
 *
 * Newton form:
 *   P(x) = c_0 + c_1*(x-x_0) + c_2*(x-x_0)*(x-x_1) + ...
 *   where c_k = f[x_0, x_1, ..., x_k] (divided differences)
 *
 * Advantage: Adding a new point requires O(t) work (append one term)
 * rather than recomputing the entire polynomial.
 * ================================================================ */

/* Compute Newton divided differences from points (x_i, y_i).
 * Returns array of coefficients c_0, c_1, ..., c_{t-1}.
 *
 * Complexity: O(t^2).
 */
GFElem* newton_divided_diffs(const GFElem* xs, const GFElem* ys,
                              int t, GFPrime p);

/* Evaluate Newton form at point x given divided differences.
 * Complexity: O(t).
 */
GFElem newton_eval(const GFElem* xs, const GFElem* diffs,
                    int t, GFElem x, GFPrime p);

/* Add a new point to an existing Newton interpolation.
 * Updates the divided differences array in-place.
 * Complexity: O(t).
 */
void newton_add_point(GFElem* xs, GFElem* diffs, int* t,
                       GFElem new_x, GFElem new_y, GFPrime p);

/* ================================================================
 * Hermite Interpolation (with derivatives)
 *
 * Given points and derivative values: (x_i, y_i, y'_i),
 * find polynomial P(x) such that P(x_i) = y_i AND P'(x_i) = y'_i.
 *
 * Used in advanced VSS: participants not only know f(i) but also
 * can verify g^{f(i)} (via commitment) requiring derivative info.
 * ================================================================ */

/* Hermite interpolation with specified values and derivatives at
 * the same set of points.
 *
 * Complexity: O(n^2) where n = number of points (counting multiplicities).
 */
GFPoly* hermite_interpolate(const GFElem* xs, const GFElem* ys,
                             const GFElem* dys, int n, GFPrime p);

/* ================================================================
 * Interpolation with Missing/Extra Data
 * ================================================================ */

/* Reconstruct minimum-degree polynomial consistent with t given points,
 * where up to e points may be erroneous.
 * This is Reed-Solomon decoding (Peterson-Gorenstein-Zierler).
 *
 * Returns the corrected polynomial and the number of errors found.
 * Returns NULL if too many errors to correct (> e).
 */
GFPoly* lagrange_decode_errors(const GFElem* xs, const GFElem* ys,
                                int n, int t, GFPrime p, int* n_errors);

/* Check if there exists a polynomial of degree < t passing through
 * all given points. Returns true if consistent.
 *
 * This is the consistency check for Shamir shares:
 * all shares should lie on the same degree-(t-1) polynomial.
 */
bool lagrange_check_consistency(const GFElem* xs, const GFElem* ys,
                                 int n, int t, GFPrime p);

/* ================================================================
 * Fast Multipoint Evaluation
 *
 * Evaluate a degree-d polynomial at m points in O(d log^2 d + m log^2 m)
 * using a polynomial remainder tree (subproduct tree).
 *
 * For large t (threshold), this is much faster than m individual
 * Horner evaluations (O(m*d) -> O((d+m) log^2 (d+m))).
 * ================================================================ */

/* Build a subproduct tree: a binary tree where each node stores
 * the product of (x - x_i) for all leaves in its subtree.
 *
 * Used as preprocessing for fast multipoint evaluation and interpolation.
 */
typedef struct PolyTreeNode {
    GFPoly*          poly;        /* product of (x - xs[i]) for leaves in subtree */
    struct PolyTreeNode* left;
    struct PolyTreeNode* right;
    int              start;       /* index of first leaf */
    int              end;         /* index of last leaf (exclusive) */
} PolyTreeNode;

PolyTreeNode* subproduct_tree_build(const GFElem* xs, int n, GFPrime p);
void subproduct_tree_free(PolyTreeNode* node);

/* Evaluate polynomial at all points in the subproduct tree.
 * The result array ys must have length n.
 */
void multipoint_eval(const GFPoly* f, const GFElem* xs, GFElem* ys,
                      int n, GFPrime p);

/* Interpolate using subproduct tree (fast polynomial interpolation).
 * Reconstruct polynomial from n points in O(n log^2 n).
 */
GFPoly* fast_interpolate(const GFElem* xs, const GFElem* ys,
                          int n, GFPrime p);

#endif /* LAGRANGE_H */
""")

# ================================================================
# HEADER: threshold.h
# ================================================================
write_file("include/threshold.h", """/*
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
                        int* participant_indices, int n_present);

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
""")

print("Headers done!")
