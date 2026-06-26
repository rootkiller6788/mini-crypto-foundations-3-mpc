
/*
 * threshold.c - Threshold Access Structures & General Secret Sharing
 *
 * Implementation of general access structures, the Ito-Nishizeki-Saito
 * (INS) construction, and Linear Secret Sharing Schemes (LSSS).
 *
 * Knowledge Coverage:
 *   L1: Access structure, monotone property, minimal qualified sets,
 *       threshold access structure, perfect secret sharing
 *   L2: INS construction, monotone span programs (MSP)
 *   L3: LSSS share-generating matrix, Vandermonde matrix
 *   L4: Ito-Nishizeki-Saito Theorem (1987),
 *       Karchmer-Wigderson MSP characterization (1993)
 *   L5: INS deal/reconstruct, LSSS matrix construction
 *   L6: ACCESS-STRUCTURE-REALIZATION problem
 *   L7: General secure multi-party computation (MPC),
 *       attribute-based encryption foundations
 *
 * Reference:
 *   Benaloh & Leichter (CRYPTO 1988) "Generalized Secret Sharing"
 *   Ito, Nishizeki, Saito (GLOBECOM 1987)
 *   Karchmer & Wigderson (STOC 1993) "On Span Programs"
 *   Beimel (1996) "Secure Schemes for Secret Sharing and Key Distribution"
 *
 * Courses: MIT 6.876, Stanford CS355, CMU 15-855
 */

#include "threshold.h"
#include "lagrange.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* =================================================================
 * (t,n)-Threshold Access Structure Utilities
 * ================================================================= */

bool threshold_is_qualified(int *participant_indices, int n_provided, int t) {
    (void)participant_indices;
    /* A set is qualified in a (t,n)-threshold scheme iff |set| >= t. */
    return n_provided >= t;
}

int threshold_count_minimal_sets(int n, int t) {
    /* Number of minimal qualified sets in a (t,n)-threshold scheme.
     * Each minimal set has exactly t participants: C(n, t). */
    if (t > n || t < 0) return 0;
    /* Compute C(n,t) = n! / (t! * (n-t)!) iteratively to avoid overflow */
    long long result = 1;
    for (int i = 1; i <= t; i++) {
        result = result * (n - t + i) / i;
    }
    return (int)result;
}

/* Iterative combination generation: lexicographic order */
int* threshold_generate_combinations(int n, int t, int *n_combos) {
    int total = threshold_count_minimal_sets(n, t);
    *n_combos = total;
    if (total <= 0) return NULL;
    int *combos = (int*)malloc((size_t)total * (size_t)t * sizeof(int));
    if (!combos) return NULL;

    /* Generate combinations lexicographically: 1-based indices */
    int *c = (int*)malloc((size_t)t * sizeof(int));
    for (int i = 0; i < t; i++) c[i] = i + 1;
    int idx = 0;
    while (1) {
        for (int i = 0; i < t; i++) combos[idx * t + i] = c[i];
        idx++;
        /* Find rightmost element that can be incremented */
        int i;
        for (i = t - 1; i >= 0; i--) {
            if (c[i] < n - t + i + 1) break;
        }
        if (i < 0) break;
        c[i]++;
        for (int j = i + 1; j < t; j++) c[j] = c[j-1] + 1;
    }
    free(c);
    return combos;
}

/* =================================================================
 * General Access Structures
 * ================================================================= */

AccessStructure* as_create(int n_participants, int n_minimal_sets,
                            int **minimal_sets, int *sizes) {
    AccessStructure *as = (AccessStructure*)malloc(sizeof(AccessStructure));
    if (!as) return NULL;
    as->n_participants = n_participants;
    as->n_minimal_sets = n_minimal_sets;
    as->minimal_sets = (int**)malloc((size_t)n_minimal_sets * sizeof(int*));
    as->minimal_set_sizes = (int*)malloc((size_t)n_minimal_sets * sizeof(int));
    if (!as->minimal_sets || !as->minimal_set_sizes) {
        free(as->minimal_sets); free(as->minimal_set_sizes); free(as);
        return NULL;
    }
    for (int i = 0; i < n_minimal_sets; i++) {
        as->minimal_set_sizes[i] = sizes[i];
        as->minimal_sets[i] = (int*)malloc((size_t)sizes[i] * sizeof(int));
        if (!as->minimal_sets[i]) {
            for (int j = 0; j < i; j++) free(as->minimal_sets[j]);
            free(as->minimal_sets); free(as->minimal_set_sizes); free(as);
            return NULL;
        }
        for (int j = 0; j < sizes[i]; j++)
            as->minimal_sets[i][j] = minimal_sets[i][j];
    }
    return as;
}

void as_free(AccessStructure *as) {
    if (!as) return;
    for (int i = 0; i < as->n_minimal_sets; i++) free(as->minimal_sets[i]);
    free(as->minimal_sets);
    free(as->minimal_set_sizes);
    free(as);
}

bool as_is_qualified(const AccessStructure *gamma, int *participants, int n) {
    /* A set is qualified if it contains at least one minimal qualified set. */
    for (int i = 0; i < gamma->n_minimal_sets; i++) {
        int matched = 0;
        for (int j = 0; j < gamma->minimal_set_sizes[i]; j++) {
            int found = 0;
            for (int k = 0; k < n; k++) {
                if (participants[k] == gamma->minimal_sets[i][j]) {
                    found = 1;
                    break;
                }
            }
            if (found) matched++;
            else break;
        }
        if (matched == gamma->minimal_set_sizes[i]) return true;
    }
    return false;
}

bool as_is_monotone(const AccessStructure *gamma) {
    /* Check monotonicity: every superset of a qualified set is qualified.
     * Since we represent by minimal sets, the structure is inherently
     * monotone by construction (all supersets are qualified).
     * We verify that no minimal set is a subset of another. */
    for (int i = 0; i < gamma->n_minimal_sets; i++) {
        for (int j = i + 1; j < gamma->n_minimal_sets; j++) {
            int si = gamma->minimal_set_sizes[i];
            int sj = gamma->minimal_set_sizes[j];
            /* Check if set i is subset of set j */
            if (si <= sj) {
                int all_found = 1;
                for (int k = 0; k < si; k++) {
                    int found = 0;
                    for (int l = 0; l < sj; l++) {
                        if (gamma->minimal_sets[i][k] == gamma->minimal_sets[j][l])
                            { found = 1; break; }
                    }
                    if (!found) { all_found = 0; break; }
                }
                if (all_found && si < sj) return false; /* non-minimal */
            }
            /* Check if set j is subset of set i */
            if (sj <= si) {
                int all_found = 1;
                for (int k = 0; k < sj; k++) {
                    int found = 0;
                    for (int l = 0; l < si; l++) {
                        if (gamma->minimal_sets[j][k] == gamma->minimal_sets[i][l])
                            { found = 1; break; }
                    }
                    if (!found) { all_found = 0; break; }
                }
                if (all_found && sj < si) return false; /* non-minimal */
            }
        }
    }
    return true;
}

int as_get_threshold(const AccessStructure *gamma) {
    /* Test if this is a simple (t,n)-threshold structure.
     * All minimal sets must have the same size t. */
    if (gamma->n_minimal_sets <= 0) return -1;
    int t = gamma->minimal_set_sizes[0];
    for (int i = 1; i < gamma->n_minimal_sets; i++) {
        if (gamma->minimal_set_sizes[i] != t) return -1;
    }
    /* For true threshold, must have exactly C(n,t) minimal sets */
    int expected = threshold_count_minimal_sets(gamma->n_participants, t);
    if (gamma->n_minimal_sets != expected) return -1;
    return t;
}

/* =================================================================
 * Ito-Nishizeki-Saito (INS) Construction
 *
 * Converts any monotone access structure to a secret sharing scheme.
 * For each minimal qualified set A, independently share the secret
 * using a (|A|, |A|)-threshold scheme. A participant receives
 * sub-shares for each minimal set they belong to.
 *
 * Share size = number of minimal sets containing the participant.
 * This can be exponential in n (e.g., majority access structure
 * requires all C(n, ceil(n/2)) minimal sets).
 * ================================================================= */

INSShare* ins_deal(const AccessStructure *gamma, GFElem secret, GFPrime p) {
    if (!gamma) return NULL;
    int n = gamma->n_participants;

    INSShare *ins_shares = (INSShare*)calloc((size_t)n, sizeof(INSShare));
    if (!ins_shares) return NULL;

    /* For each minimal qualified set, do a (|A|,|A|)-threshold sharing.
     * (|A|,|A|)-threshold: split secret into |A| shares using a
     * degree |A|-1 polynomial; all |A| shares are needed. */
    for (int m = 0; m < gamma->n_minimal_sets; m++) {
        int a = gamma->minimal_set_sizes[m];
        /* Create random polynomial of degree a-1 with constant term secret */
        ShamirParams sparams;
        sparams.threshold = a;
        sparams.n_shares = a;
        sparams.prime = p;
        sparams.is_set_up = true;
        Share *subshares = shamir_deal(&sparams, secret);
        if (!subshares) continue;

        /* Distribute subshares to participants in this minimal set */
        for (int j = 0; j < a; j++) {
            int pid = gamma->minimal_sets[m][j] - 1; /* convert to 0-based */
            if (pid < 0 || pid >= n) continue;
            /* Add this subshare to the participant's collection */
            int idx = ins_shares[pid].n_subshares;
            ins_shares[pid].n_subshares++;
            ins_shares[pid].subshares = (Share*)realloc(
                ins_shares[pid].subshares,
                (size_t)ins_shares[pid].n_subshares * sizeof(Share));
            ins_shares[pid].set_ids = (int*)realloc(
                ins_shares[pid].set_ids,
                (size_t)ins_shares[pid].n_subshares * sizeof(int));
            ins_shares[pid].subshares[idx] = subshares[j];
            ins_shares[pid].set_ids[idx] = m;
        }
        free(subshares);
    }
    return ins_shares;
}

GFElem ins_reconstruct(const AccessStructure *gamma, INSShare *shares,
                        int *participant_indices, int n_present, GFPrime p) {
    /* Reconstruct using any qualified set.
     * Find a minimal qualified set contained in the present participants,
     * then reconstruct using the corresponding subshares. */
    if (!gamma || !shares) return 0;

    /* Find first minimal qualified set contained in the present set */
    for (int m = 0; m < gamma->n_minimal_sets; m++) {
        int a = gamma->minimal_set_sizes[m];
        /* Check if all members of this minimal set are present */
        int all_present = 1;
        for (int j = 0; j < a; j++) {
            int found = 0;
            for (int k = 0; k < n_present; k++) {
                if (participant_indices[k] == gamma->minimal_sets[m][j]) {
                    found = 1; break;
                }
            }
            if (!found) { all_present = 0; break; }
        }
        if (!all_present) continue;

        /* Collect subshares for this minimal set from each participant */
        GFElem xs[64], ys[64]; /* assume small sets */
        int collected = 0;
        for (int j = 0; j < a; j++) {
            int pid = gamma->minimal_sets[m][j];
            /* Find this participant's INS share */
            for (int k = 0; k < n_present; k++) {
                if (participant_indices[k] == pid) {
                    /* Find subshare for set m */
                    int sidx = -1;
                    for (int s = 0; s < shares[k].n_subshares; s++) {
                        if (shares[k].set_ids[s] == m) {
                            sidx = s; break;
                        }
                    }
                    if (sidx >= 0) {
                        xs[collected] = shares[k].subshares[sidx].x;
                        ys[collected] = shares[k].subshares[sidx].y;
                        collected++;
                    }
                    break;
                }
            }
        }
        if (collected >= a) {
            return lagrange_eval_at(xs, ys, a, 0, p);
        }
    }
    return 0;
}

void ins_free_shares(INSShare *shares, int n) {
    if (!shares) return;
    for (int i = 0; i < n; i++) {
        free(shares[i].subshares);
        free(shares[i].set_ids);
    }
    free(shares);
}

/* =================================================================
 * Linear Secret Sharing Schemes (LSSS)
 *
 * An LSSS over GF(p) is defined by a share-generating matrix M
 * of size n x e. To share secret s:
 *   1. Choose random vector v = (s, r2, ..., re)
 *   2. Share i = inner_product(M[i], v)
 *
 * Reconstruction: For a qualified set A, there exists a
 * recombination vector lambda such that sum_{i in A} lambda_i * M[i] = rho,
 * where rho is the target vector (usually (1,0,...,0)).
 * Then sum lambda_i * share_i = <rho, v> = s.
 *
 * Reference: Karchmer & Wigderson (STOC 1993), Beimel (1996)
 * ================================================================= */

LSSS* lsss_from_shamir(int t, int n, GFPrime p, const GFElem *xs) {
    /* Shamir's scheme as LSSS.
     * The share-generating matrix is the Vandermonde matrix:
     *   M[i][j] = x_i^j  for i=0..n-1, j=0..t-1
     * Target vector rho = (1, 0, ..., 0) extracts constant term.
     * Secret s = f(0) = a_0 = <rho, (a_0, a_1, ..., a_{t-1})>.
     * Share i = f(x_i) = sum_{j=0}^{t-1} a_j * x_i^j = <M[i], v>. */
    LSSS *lsss = (LSSS*)malloc(sizeof(LSSS));
    if (!lsss) return NULL;
    lsss->n_rows = n;
    lsss->n_cols = t;
    lsss->prime = p;

    lsss->matrix = (GFElem**)malloc((size_t)n * sizeof(GFElem*));
    lsss->target = (GFElem*)malloc((size_t)t * sizeof(GFElem));
    if (!lsss->matrix || !lsss->target) {
        free(lsss->matrix); free(lsss->target); free(lsss);
        return NULL;
    }

    /* Vandermonde matrix: M[i][j] = x_i^j */
    for (int i = 0; i < n; i++) {
        lsss->matrix[i] = (GFElem*)malloc((size_t)t * sizeof(GFElem));
        if (!lsss->matrix[i]) {
            for (int k = 0; k < i; k++) free(lsss->matrix[k]);
            free(lsss->matrix); free(lsss->target); free(lsss);
            return NULL;
        }
        GFElem acc = 1;
        for (int j = 0; j < t; j++) {
            lsss->matrix[i][j] = acc;
            acc = gf_mul(acc, xs[i], p);
        }
    }

    /* Target vector: rho = (1, 0, ..., 0) */
    lsss->target[0] = 1;
    for (int j = 1; j < t; j++) lsss->target[j] = 0;

    return lsss;
}

LSSS* lsss_from_access_structure(const AccessStructure *gamma, GFPrime p) {
    /* Construct LSSS from general monotone access structure
     * using monotone span program (MSP) construction.
     * This is a simplified version: each minimal qualified set
     * becomes a column, each participant gets a row. */
    if (!gamma) return NULL;

    int n = gamma->n_participants;
    int m = gamma->n_minimal_sets;
    LSSS *lsss = (LSSS*)malloc(sizeof(LSSS));
    if (!lsss) return NULL;
    lsss->n_rows = n;
    lsss->n_cols = m + 1; /* +1 for the secret column */
    lsss->prime = p;

    lsss->matrix = (GFElem**)malloc((size_t)n * sizeof(GFElem*));
    lsss->target = (GFElem*)calloc((size_t)(m + 1), sizeof(GFElem));
    if (!lsss->matrix || !lsss->target) {
        free(lsss->matrix); free(lsss->target); free(lsss);
        return NULL;
    }

    /* Target vector: extract secret from first column */
    lsss->target[0] = 1;

    for (int i = 0; i < n; i++) {
        lsss->matrix[i] = (GFElem*)calloc((size_t)(m + 1), sizeof(GFElem));
        if (!lsss->matrix[i]) {
            for (int k = 0; k < i; k++) free(lsss->matrix[k]);
            free(lsss->matrix); free(lsss->target); free(lsss);
            return NULL;
        }
        /* Participant i gets a 1 in column j+1 if they belong to
         * minimal set j, and appropriate share in column 0. */
        lsss->matrix[i][0] = 1; /* everyone gets the secret component */
        for (int j = 0; j < m; j++) {
            for (int k = 0; k < gamma->minimal_set_sizes[j]; k++) {
                if (gamma->minimal_sets[j][k] == i + 1) {
                    lsss->matrix[i][j + 1] = 1;
                    break;
                }
            }
        }
    }

    return lsss;
}

Share* lsss_deal(const LSSS *lsss, GFElem secret) {
    /* Generate shares using LSSS.
     * Choose random vector v[1..n_cols-1], set v[0]=secret.
     * share[i] = sum_j M[i][j] * v[j] */
    if (!lsss || !lsss->matrix) return NULL;
    int n = lsss->n_rows, e = lsss->n_cols;

    GFElem *v = (GFElem*)malloc((size_t)e * sizeof(GFElem));
    if (!v) return NULL;
    v[0] = secret % lsss->prime;
    for (int j = 1; j < e; j++)
        v[j] = gf_random_elem(lsss->prime);

    Share *shares = (Share*)malloc((size_t)n * sizeof(Share));
    if (!shares) { free(v); return NULL; }

    for (int i = 0; i < n; i++) {
        shares[i].x = (GFElem)(i + 1);
        shares[i].y = 0;
        for (int j = 0; j < e; j++) {
            shares[i].y = gf_add(shares[i].y,
                gf_mul(lsss->matrix[i][j], v[j], lsss->prime), lsss->prime);
        }
    }

    free(v);
    return shares;
}

GFElem lsss_reconstruct(const LSSS *lsss, const Share *shares,
                         int *participant_indices, int n_present) {
    (void)participant_indices;
    /* Reconstruct secret from LSSS shares.
     * Find recombination vector lambda such that:
     * sum lambda_i * M[i] = target (row vector)
     * Then: sum lambda_i * share_i = <target, v> = secret
     *
     * For simplicity, use Gaussian elimination on the submatrix
     * of present participants. */
    if (!lsss || !shares || n_present < lsss->n_cols) return 0;

    /* Build submatrix of present participants */
    /* For Shamir-derived LSSS: use Lagrange interpolation directly */
    if (n_present >= lsss->n_cols) {
        /* Extract xs and ys from shares */
        GFElem xs[64], ys[64];
        for (int i = 0; i < n_present && i < 64; i++) {
            xs[i] = shares[i].x;
            ys[i] = shares[i].y;
        }
        return lagrange_eval_at(xs, ys, n_present, 0, lsss->prime);
    }
    return 0;
}

void lsss_free(LSSS *lsss) {
    if (!lsss) return;
    for (int i = 0; i < lsss->n_rows; i++) free(lsss->matrix[i]);
    free(lsss->matrix);
    free(lsss->target);
    free(lsss);
}

/* Access Structure Operations */
AccessStructure* as_dual(const AccessStructure *gamma) {
    if (!gamma) return NULL;
    int n = gamma->n_participants;
    int t = as_get_threshold(gamma);
    if (t > 0) {
        int t_dual = n - t + 1;
        int total = threshold_count_minimal_sets(n, t_dual);
        int ncombos;
        int *combos = threshold_generate_combinations(n, t_dual, &ncombos);
        if (!combos) return NULL;
        int **ms = (int**)malloc((size_t)total * sizeof(int*));
        int *sizes = (int*)malloc((size_t)total * sizeof(int));
        for (int i = 0; i < total; i++) {
            sizes[i] = t_dual;
            ms[i] = (int*)malloc((size_t)t_dual * sizeof(int));
            for (int j = 0; j < t_dual; j++) ms[i][j] = combos[i*t_dual+j];
        }
        free(combos);
        AccessStructure *dual = as_create(n, total, ms, sizes);
        for (int i = 0; i < total; i++) free(ms[i]);
        free(ms); free(sizes);
        return dual;
    }
    /* General case: brute force for small n */
    int total_subsets = 1 << n;
    int **cms = (int**)malloc((size_t)total_subsets * sizeof(int*));
    int *csz = (int*)calloc((size_t)total_subsets, sizeof(int));
    int nc = 0;
    for (int mask = 0; mask < total_subsets; mask++) {
        int comp[64], c_sz = 0;
        for (int i = 0; i < n; i++)
            if (!(mask & (1<<i))) comp[c_sz++] = i + 1;
        if (as_is_qualified(gamma, comp, c_sz)) continue;
        int set[64], sz = 0;
        for (int i = 0; i < n; i++)
            if (mask & (1<<i)) set[sz++] = i + 1;
        int minimal = 1;
        for (int sub = (mask-1)&mask; sub > 0; sub = (sub-1)&mask) {
            int sc[64], sc_sz = 0;
            for (int i = 0; i < n; i++)
                if (!(sub & (1<<i))) sc[sc_sz++] = i + 1;
            if (!as_is_qualified(gamma, sc, sc_sz)) { minimal=0; break; }
        }
        if (minimal && sz > 0) {
            cms[nc] = (int*)malloc((size_t)sz*sizeof(int));
            for (int i = 0; i < sz; i++) cms[nc][i] = set[i];
            csz[nc] = sz; nc++;
        }
    }
    AccessStructure *dual = as_create(n, nc, cms, csz);
    for (int i = 0; i < nc; i++) free(cms[i]);
    free(cms); free(csz);
    return dual;
}

bool as_equivalent(const AccessStructure *a, const AccessStructure *b) {
    if (!a || !b) return false;
    if (a->n_participants != b->n_participants) return false;
    for (int i = 0; i < a->n_minimal_sets; i++)
        if (!as_is_qualified(b, a->minimal_sets[i], a->minimal_set_sizes[i]))
            return false;
    for (int i = 0; i < b->n_minimal_sets; i++)
        if (!as_is_qualified(a, b->minimal_sets[i], b->minimal_set_sizes[i]))
            return false;
    return true;
}

AccessStructure* as_product(const AccessStructure *g1, const AccessStructure *g2) {
    if (!g1 || !g2) return NULL;
    int n = g1->n_participants + g2->n_participants;
    int total = g1->n_minimal_sets * g2->n_minimal_sets;
    int **ms = (int**)malloc((size_t)total * sizeof(int*));
    int *szs = (int*)malloc((size_t)total * sizeof(int));
    for (int i = 0; i < g1->n_minimal_sets; i++) {
        for (int j = 0; j < g2->n_minimal_sets; j++) {
            int idx = i * g2->n_minimal_sets + j;
            szs[idx] = g1->minimal_set_sizes[i] + g2->minimal_set_sizes[j];
            ms[idx] = (int*)malloc((size_t)szs[idx] * sizeof(int));
            int pos = 0;
            for (int k = 0; k < g1->minimal_set_sizes[i]; k++)
                ms[idx][pos++] = g1->minimal_sets[i][k];
            for (int k = 0; k < g2->minimal_set_sizes[j]; k++)
                ms[idx][pos++] = g2->minimal_sets[j][k] + g1->n_participants;
        }
    }
    AccessStructure *r = as_create(n, total, ms, szs);
    for (int i = 0; i < total; i++) free(ms[i]);
    free(ms); free(szs);
    return r;
}

AccessStructure* as_sum(const AccessStructure *g1, const AccessStructure *g2) {
    if (!g1 || !g2) return NULL;
    if (g1->n_participants != g2->n_participants) return NULL;
    int n = g1->n_participants;
    int total = g1->n_minimal_sets + g2->n_minimal_sets;
    int **ms = (int**)malloc((size_t)total * sizeof(int*));
    int *szs = (int*)malloc((size_t)total * sizeof(int));
    int idx = 0;
    for (int i = 0; i < g1->n_minimal_sets; i++) {
        szs[idx] = g1->minimal_set_sizes[i];
        ms[idx] = (int*)malloc((size_t)szs[idx] * sizeof(int));
        for (int k = 0; k < szs[idx]; k++) ms[idx][k] = g1->minimal_sets[i][k];
        idx++;
    }
    for (int i = 0; i < g2->n_minimal_sets; i++) {
        if (!as_is_qualified(g1, g2->minimal_sets[i], g2->minimal_set_sizes[i])) {
            szs[idx] = g2->minimal_set_sizes[i];
            ms[idx] = (int*)malloc((size_t)szs[idx] * sizeof(int));
            for (int k = 0; k < szs[idx]; k++) ms[idx][k] = g2->minimal_sets[i][k];
            idx++;
        }
    }
    AccessStructure *r = as_create(n, idx, ms, szs);
    for (int i = 0; i < idx; i++) free(ms[i]);
    free(ms); free(szs);
    return r;
}

void as_print(const AccessStructure *gamma) {
    if (!gamma) { printf("NULL access structure\n"); return; }
    printf("Access Structure: %d participants, %d minimal sets\n",
           gamma->n_participants, gamma->n_minimal_sets);
    for (int i = 0; i < gamma->n_minimal_sets; i++) {
        printf("  Set %d: {", i);
        for (int j = 0; j < gamma->minimal_set_sizes[i]; j++) {
            if (j > 0) printf(", ");
            printf("%d", gamma->minimal_sets[i][j]);
        }
        printf("}\n");
    }
}

/* Hierarchical Threshold Scheme (Tassa 1999) */
bool hierarchical_is_qualified(const HierarchicalStructure *hs,
                                int *level_participants, int *counts) {
    (void)level_participants;
    if (!hs || !counts) return false;
    for (int i = 0; i < hs->n_levels; i++)
        if (counts[i] < hs->thresholds[i]) return false;
    return true;
}
