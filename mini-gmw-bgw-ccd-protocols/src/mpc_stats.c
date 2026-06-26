/*
 * mpc_stats.c — MPC Protocol Statistics and Security Parameters
 *
 * L2 Core Concept:
 *   MPC protocol comparison requires measuring communication complexity,
 *   round complexity, and computational cost. These statistics allow
 *   direct comparison of GMW, BGW, and CCD protocols.
 *
 *   GMW complexity: O(|C|) OT calls (1 per AND gate), O(depth(C)) rounds
 *   BGW complexity: O(n^2) field elements per MULT gate (degree reduction)
 *   CCD overhead: constant factor × semi-honest protocol
 *
 * Reference: Cramer, Damgård, Nielsen (2015) "Secure MPC" §1.4
 */

#include "mpc_common.h"
#include <stdio.h>
#include <string.h>

/* ── Initialize stats to zero ────────────────────────────── */

void mpc_stats_init(MPCStats* s) {
    memset(s, 0, sizeof(MPCStats));
}

/* ── Print protocol statistics ───────────────────────────── */

void mpc_stats_print(const MPCStats* s) {
    printf("=== MPC Protocol Statistics ===\n");
    printf("  Gates:         XOR=%d  AND=%d  ADD=%d  MULT=%d\n",
           s->n_xor_gates, s->n_and_gates, s->n_add_gates, s->n_mult_gates);
    printf("  OT calls:      %d\n", s->n_ot_calls);
    printf("  Commitments:   %d\n", s->n_commitments);
    printf("  Broadcasts:    %d\n", s->n_broadcasts);
    printf("  Communication: %lld bytes\n", (long long)s->communication_bytes);
    printf("  Elapsed:       %.6f seconds\n", s->elapsed_seconds);
}

/* ── Initialize security parameters ──────────────────────── */

void mpc_security_params_init(MPCSecurityParams* p, int n, int t,
                               MPCAdversaryModel adv, int computational) {
    p->n_parties     = n;
    p->threshold     = t;
    p->adversary     = adv;
    p->computational = computational;
    p->stat_sec      = 40;   /* 2^{-40} statistical security */
    p->comp_sec      = 128;  /* 128-bit computational security */
}

/* ── Print security parameter summary ────────────────────── */

void mpc_security_params_print(const MPCSecurityParams* p) {
    printf("=== MPC Security Parameters ===\n");
    printf("  Parties:       n=%d\n", p->n_parties);
    printf("  Threshold:     t=%d", p->threshold);
    if (p->threshold < p->n_parties / 2) {
        printf(" (honest majority, t < n/2)");
    } else {
        printf(" (dishonest majority, t >= n/2)");
    }
    printf("\n");
    printf("  Adversary:     ");
    switch (p->adversary) {
        case MPC_SEMI_HONEST: printf("Semi-Honest (Honest-But-Curious)\n"); break;
        case MPC_MALICIOUS:   printf("Malicious (Active/Byzantine)\n");     break;
        case MPC_COVERT:      printf("Covert (Deterrence-based)\n");       break;
    }
    printf("  Security:      %s\n", p->computational ? "Computational" : "Info-Theoretic");
    printf("  Stat sec:      2^{-%d}\n", p->stat_sec);
    printf("  Comp sec:      %d-bit\n", p->comp_sec);

    /* Protocol recommendation based on parameters */
    printf("  Recommended:   ");
    if (!p->computational && p->threshold < p->n_parties / 3) {
        printf("BGW (malicious, t < n/3)\n");
    } else if (!p->computational && p->threshold < p->n_parties / 2) {
        printf("BGW (semi-honest, t < n/2)\n");
    } else if (p->computational) {
        printf("GMW (computational, any t < n)\n");
    } else {
        printf("No information-theoretic protocol possible\n");
    }
}
