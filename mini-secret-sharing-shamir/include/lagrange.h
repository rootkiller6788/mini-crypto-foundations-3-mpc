/*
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
void barycentric_weights_add_point(const GFElem* xs, GFElem* old_weights, int t,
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
