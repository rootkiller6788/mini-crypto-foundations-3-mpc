# Course Alignment — Honest Majority vs Dishonest Majority MPC

## Nine-School Curriculum Mapping

| School | Course | Topics Covered | Implementation |
|--------|--------|---------------|----------------|
| **MIT** | 6.841 Adv Complexity | GMW theorem, OT completeness, garbled circuits | `gmw_verify_completeness`, `dm_garble_circuit` |
| **Stanford** | CS254 Comp Complexity | BGW/CCD protocols, information-theoretic MPC | `bgw_init`, `bgw_mul`, `bgw_degree_reduce` |
| **Stanford** | CS355 Secure MPC | Honest vs dishonest majority taxonomy | `mpc_classify_majority`, `dm_compare_feasibility` |
| **Berkeley** | CS278 Comp Complexity | Cleve fairness impossibility | `dm_cleve_fairness_impossible` |
| **CMU** | 15-855 Grad Complexity | GMW protocol, Boolean circuit evaluation | `gmw_and`, `gmw_evaluate_circuit` |
| **Princeton** | COS 551 Adv Complexity | Threshold cryptography, proactive security | `dkg_generate`, `proactive_refresh` |
| **Caltech** | CS 151 Complexity | Information theory in MPC | `ss_privacy_guarantee`, `threshold_adversary_advantage` |
| **Cambridge** | Part II Complexity | Shamir secret sharing, Lagrange interpolation | `ss_shamir_share`, `ss_lagrange_coefficients` |
| **Oxford** | Adv Complexity | Round complexity, communication lower bounds | `mpc_round_lower_bound` |
| **ETH** | 263-4650 Adv Complexity | DKG, VSS, gradecast | `bgw_vss_share`, `ccd_gradecast` |

## Key Textbooks
- Arora & Barak (2009): Computational Complexity — MPC feasibility
- Goldreich (2004): Foundations of Cryptography Vol. 2 — GMW, BGW protocols
- Lindell & Pinkas (2009): Secure Multiparty Computation for Privacy Preserving Data Mining
- Cramer, Damgard, Nielsen (2015): Secure Multiparty Computation and Secret Sharing
