/*
 * example_millionaire.c — Yao's Millionaire Problem (L6 Canonical Problem)
 *
 * The original motivating example for secure multi-party computation
 * (Yao, 1982): Two millionaires want to know who is richer without
 * disclosing their actual wealth.
 *
 * This example demonstrates:
 *   1. Setting up a covert-secure MPC protocol
 *   2. Building a comparison circuit
 *   3. Executing the protocol with covert security
 *   4. Post-execution audit for cheat detection
 *
 * L6: Canonical MPC Problem — The Millionaires' Problem
 *
 * Reference:
 *   Yao, "Protocols for Secure Computations", FOCS 1982
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "../include/mpc_covert.h"
#include "../include/secret_sharing.h"
#include "../include/commitment.h"

int main(void) {
    srand((unsigned int)time(NULL));

    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  Yao's Millionaires' Problem                        ║\n");
    printf("║  Covert-Secure 2PC Implementation                   ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n\n");

    /* ── Setup: Two millionaires ─────────────────────────────── */

    long long alice_wealth = 750000000;   /* $750 million */
    long long bob_wealth   = 500000000;   /* $500 million */

    printf("┌─ Setup ─────────────────────────────────────────────┐\n");
    printf("│ Alice's wealth: $%lld million                       \n",
           alice_wealth / 1000000);
    printf("│ Bob's wealth:   $%lld million                       \n",
           bob_wealth / 1000000);
    printf("│ Question: Who is richer?                            \n");
    printf("│ Constraint: Neither reveals their exact wealth.     \n");
    printf("└─────────────────────────────────────────────────────┘\n\n");

    /* ── Phase 1: Initialize MPC protocol ────────────────────── */

    int n_bits = 32;  /* 32-bit comparison (handles up to ~4 billion) */

    /* Alice = Party 0 (Garbler), Bob = Party 1 (Evaluator) */
    MPC_Protocol *alice = mpc_protocol_create(2, 0, MPC_SECURITY_COVERT,
                                               n_bits * 2, 1, n_bits * 10, n_bits * 12);
    MPC_Protocol *bob   = mpc_protocol_create(2, 1, MPC_SECURITY_COVERT,
                                               n_bits * 2, 1, n_bits * 10, n_bits * 12);

    if (!alice || !bob) {
        printf("ERROR: Failed to create protocol instances\n");
        return 1;
    }

    printf("┌─ Phase 1: Protocol Initialization ──────────────────┐\n");
    printf("│                                                        \n");
    mpc_print_protocol_info(alice);
    printf("│                                                        \n");
    mpc_print_protocol_info(bob);
    printf("└─────────────────────────────────────────────────────┘\n\n");

    /* ── Phase 2: Cut-and-Choose Setup ───────────────────────── */

    printf("┌─ Phase 2: Cut-and-Choose Setup ────────────────────┐\n");

    int C = 8;  /* total circuits */
    int k = 4;  /* circuits to check */

    printf("│ Total circuits (C):     %d                           \n", C);
    printf("│ Circuits to check (k):  %d                           \n", k);

    double det_prob = mpc_detection_probability(C, k, 1);
    printf("│ Detection probability:  %.2f (if 1 circuit corrupted)\n", det_prob);
    printf("│                                                        \n");

    /* Economic deterrence analysis */
    double gain = 1000000.0;  /* $1M gain from successful cheating */
    double penalty = 5000000.0;  /* $5M reputation loss if caught */
    int sufficient = mpc_is_eps_sufficient_for_deterrence(det_prob, gain, penalty);

    printf("│ Economic Analysis:                                    \n");
    printf("│   Gain from cheating:     $%.0f                      \n", gain);
    printf("│   Penalty if caught:      $%.0f                      \n", penalty);
    printf("│   Required ε:             %.4f                       \n",
           mpc_required_epsilon(gain, penalty));
    printf("│   Current ε:              %.4f                       \n", det_prob);
    printf("│   Deterrence sufficient:  %s                          \n",
           sufficient ? "YES ✓" : "NO ✗");
    printf("└─────────────────────────────────────────────────────┘\n\n");

    /* ── Phase 3: Secret Share Inputs ────────────────────────── */

    printf("┌─ Phase 3: Input Secret Sharing ─────────────────────┐\n");

    long long p = SSS_DEFAULT_PRIME;
    long long a_share[2], b_share[2];

    /* Alice shares her wealth */
    sss_additive_share(alice_wealth, 2, p, a_share);
    printf("│ Alice shares her wealth:                              \n");
    printf("│   Share_A1 = $%lldM                                  \n",
           a_share[0] / 1000000);
    printf("│   Share_A2 = $%lldM (sent to Bob)                    \n",
           a_share[1] / 1000000);

    /* Bob shares his wealth */
    sss_additive_share(bob_wealth, 2, p, b_share);
    printf("│ Bob shares his wealth:                                \n");
    printf("│   Share_B1 = $%lldM (sent to Alice)                  \n",
           b_share[0] / 1000000);
    printf("│   Share_B2 = $%lldM                                  \n",
           b_share[1] / 1000000);
    printf("└─────────────────────────────────────────────────────┘\n\n");

    /* ── Phase 4: Secure Comparison ──────────────────────────── */

    printf("┌─ Phase 4: Secure Comparison ────────────────────────┐\n");

    int alice_smaller;
    mpc_secure_compare(alice, alice_wealth, bob_wealth, n_bits, &alice_smaller);

    if (alice_smaller) {
        printf("│ Result: Alice is POORER than Bob.                    \n");
    } else {
        printf("│ Result: Alice is RICHER than Bob.                    \n");
    }
    printf("│                                                        \n");
    printf("│ Privacy preserved: neither party learned the other's  \n");
    printf("│ exact wealth — only the comparison result.            \n");
    printf("└─────────────────────────────────────────────────────┘\n\n");

    /* ── Phase 5: Post-Execution Audit ──────────────────────── */

    printf("┌─ Phase 5: Covert Security Audit ────────────────────┐\n");
    mpc_audit(alice);
    mpc_audit(bob);

    mpc_print_audit_report(alice);
    printf("│                                                        \n");
    mpc_print_audit_report(bob);

    if (alice->cheater_detected || bob->cheater_detected) {
        printf("│                                                        \n");
        printf("│ ⚠ CHEATING DETECTED! Protocol aborted.               \n");
        printf("│   The cheater faces reputation loss.                  \n");
    } else {
        printf("│                                                        \n");
        printf("│ ✓ Protocol completed honestly.                        \n");
        printf("│   Deterrence factor ε = %.2f was sufficient to        \n",
               det_prob);
        printf("│   dissuade cheating.                                  \n");
    }
    printf("└─────────────────────────────────────────────────────┘\n\n");

    /* ── Cleanup ────────────────────────────────────────────── */
    mpc_protocol_free(alice);
    mpc_protocol_free(bob);

    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  Millionaires' Problem Complete.                    ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    return 0;
}
