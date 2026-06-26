# Knowledge Graph — Honest Majority vs Dishonest Majority MPC

## L1: Definitions (Complete)
| Concept | C Definition | Lean |
|---------|-------------|------|
| MPC Security Model | `mpc_security_model_t` (semi-honest, malicious, covert) | - |
| Majority Type | `mpc_majority_type_t` (honest strict, honest crypto, dishonest) | - |
| Corruption Model | `mpc_corruption_model_t` (static, adaptive, mobile) | - |
| Synchrony Model | `mpc_synchrony_model_t` (sync, async, partially sync) | - |
| Output Delivery | `mpc_output_type_t` (guaranteed, fair, unfair, identifiable abort) | - |
| MPC Instance | `mpc_instance_t` (n parties, t threshold, config) | - |
| Field Element | `mpc_field_element_t` (256-bit GF(p) element) | - |
| Secret Share | `mpc_share_t` (x, y coordinates on polynomial) | - |
| BGW Wire | `bgw_wire_t` (Shamir-shared value on circuit wire) | - |
| GMW Wire | `gmw_wire_t` (XOR-shared boolean on circuit wire) | - |
| Garbled Wire | `garbled_wire_t` (label pair for Yao circuit) | - |
| DKG State | `dkg_instance_t` (distributed key generation) | - |
| Proactive SS | `proactive_ss_t` (mobile adversary defense) | - |

## L2: Core Concepts (Complete)
- Information-theoretic vs computational security
- Feasibility taxonomy: t < n/3 (CCD), t < n/2 (BGW), t < n (GMW/Yao)
- Fairness impossibility (Cleve 1986): t >= n/2 => no guaranteed delivery
- Round complexity lower bound (GIKR 2002): t >= n/2 => 2 rounds minimum
- Perfect privacy of Shamir sharing: H(s | t shares) = H(s)
- Linear homomorphism: addition/subtraction free in BGW and GMW
- OT necessity for Boolean multiplication (Impagliazzo-Rudich 1989)

## L3: Mathematical Structures (Complete)
- Finite field GF(p): add, sub, mul, inv (Euclidean), pow (binary exponentiation)
- Polynomial arithmetic over GF(p): eval (Horner), add, mul, Lagrange coefficients
- Vandermonde matrix structure (implicit in Lagrange interpolation)
- 256-bit multi-precision arithmetic (4×64-bit limbs)
- Binary extended Euclidean algorithm (Stein) for modular inverse

## L4: Fundamental Laws (Complete)
| Theorem | Function | Source |
|---------|----------|--------|
| BGW completeness (t < n/2) | `bgw_verify_completeness` | BGW 1988 |
| CCD tight bound (t < n/3) | `ccd_check_precondition` | CCD 1988 |
| Cleve fairness impossibility | `dm_cleve_fairness_impossible` | Cleve 1986 |
| GMW completeness (t < n) | `gmw_verify_completeness` | GMW 1987 |
| IT impossibility for t >= n/2 | `dm_info_theoretic_impossible` | BGW+CCD |
| Honest majority feasibility bound | `hm_mpc_feasibility_bound` | BGW+CCD+Cleve |
| Dishonest majority feasibility comparison | `dm_compare_feasibility` | Synthesis |
| Shamir correctness + privacy | `ss_shamir_share/reconstruct` | Shamir 1979 |
| Lagrange interpolation uniqueness | `ss_lagrange_coefficients` | Standard |

## L5: Algorithms/Methods (Complete)
| Algorithm | Implementation |
|-----------|---------------|
| BGW input sharing (random degree-t polynomial) | `bgw_input_share` |
| BGW addition (free, local) | `bgw_add` |
| BGW subtraction (free, local) | `bgw_sub` |
| BGW constant multiplication (free, local) | `bgw_cmul` |
| BGW multiplication + degree reduction | `bgw_mul`, `bgw_degree_reduce` |
| BGW output reconstruction (Lagrange) | `bgw_output_reveal` |
| BGW Verifiable Secret Sharing | `bgw_vss_share`, `bgw_vss_verify` |
| BGW circuit builder + evaluator | `bgw_add_gate`, `bgw_evaluate_circuit` |
| GMW input sharing (XOR) | `gmw_input_share` |
| GMW XOR gate (free, local) | `gmw_xor` |
| GMW NOT gate (free, local) | `gmw_not` |
| GMW AND gate (requires OT) | `gmw_and` |
| GMW OR gate (via De Morgan) | `gmw_or` |
| GMW NAND gate (universal) | `gmw_nand` |
| GMW output reveal (XOR sum) | `gmw_output_reveal` |
| GMW circuit builder + evaluator | `gmw_add_gate`, `gmw_evaluate_circuit` |
| 1-out-of-2 OT simulation | `dm_simulate_ot` |
| OT extension (IKNP 2003) | `dm_ot_extension` |
| Beaver triple generation | `dm_beaver_triple` |
| Beaver multiplication | `dm_beaver_multiply` |
| Yao garbled circuit garble | `dm_garble_circuit` |
| Yao garbled circuit evaluate | `dm_evaluate_garbled` |
| DKG (GJKR 1999) | `dkg_init`, `dkg_generate` |
| Threshold Schnorr signing | `thresh_sig_generate_share`, `thresh_sig_combine`, `thresh_sig_verify` |
| Proactive secret sharing refresh | `proactive_init`, `proactive_refresh` |
| Proactive share recovery | `proactive_recover_share` |
| Threshold ElGamal decryption | `thresh_dec_generate_share`, `thresh_dec_combine` |
| CCD gradecast (t < n/3) | `ccd_gradecast` |

## L6: Canonical Problems (Complete)
- Secure sum (BGW): example_secure_sum.c
- Millionaires' Problem (GMW): example_millionaires.c
- Distributed PKI with threshold signatures: example_threshold_sig.c

## L7: Applications (Complete, 3 applications)
- Distributed Certificate Authority (threshold signatures for PKI)
- Blockchain validator committees (DKG + threshold signing)
- DNSSEC root key management (proactive secret sharing)

## L8: Advanced Topics (Partial, 2 topics)
- Proactive security against mobile adversary (Ostrovsky-Yung 1991)
- OT extension for efficient dishonest-majority MPC (IKNP 2003, Beaver 1996)
- Beaver triples and preprocessing model (SPDZ paradigm)

## L9: Research Frontiers (Partial)
- UC-secure MPC with dishonest majority (Canetti 2000+)
- Information-theoretic garbled circuits
- Post-quantum MPC (LWE-based)
