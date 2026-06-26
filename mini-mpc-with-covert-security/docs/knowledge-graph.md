# Knowledge Graph — Mini-MPC-with-Covert-Security

## L1: Definitions — Complete ✓

| # | Concept | Code Artifact |
|---|---------|---------------|
| 1 | Covert Security (Aumann-Lindell 2007) | `mpc_covert.h: CovertAdversary` |
| 2 | Ideal-World / Real-World simulation | `mpc_covert.c: mpc_execute` |
| 3 | Deterrence factor ε | `mpc_covert.c: mpc_detection_probability` |
| 4 | Semi-honest (passive) adversary | `mpc_covert.h: MPC_SECURITY_SEMI_HONEST` |
| 5 | Malicious (active) adversary | `mpc_covert.h: MPC_SECURITY_MALICIOUS` |
| 6 | Covert adversary (rational cheater) | `mpc_covert.h: MPC_SECURITY_COVERT` |
| 7 | (t,n)-threshold secret sharing | `secret_sharing.h: SSS_Share, sss_shamir_share` |
| 8 | Shamir Secret Sharing (1979) | `secret_sharing.c: sss_shamir_share` |
| 9 | Additive Secret Sharing | `secret_sharing.c: sss_additive_share` |
| 10 | 1-out-of-2 Oblivious Transfer | `oblivious_transfer.h: OT_SenderMsg, OT_ReceiverChoice` |
| 11 | OT extension (IKNP03) | `oblivious_transfer.c: ot_extend_iknp` |
| 12 | Garbled Circuit (Yao 1986) | `garbled_circuit.h: GC_GarbledCircuit` |
| 13 | Garbler / Evaluator roles | `garbled_circuit.h: gc_garble, gc_evaluate` |
| 14 | Commitment Scheme | `commitment.h: commit_hash_create` |
| 15 | Pedersen Commitment | `commitment.c: commit_pedersen_create` |
| 16 | Cut-and-Choose paradigm | `commitment.c: commit_cut_and_choose` |

## L2: Core Concepts — Complete ✓

| # | Concept | Code Artifact |
|---|---------|---------------|
| 1 | Security against covert adversaries | `mpc_covert.h: MPC_SecurityLevel` |
| 2 | Point-and-permute optimization | `garbled_circuit.c: gc_evaluate` color bits |
| 3 | Free-XOR optimization | `garbled_circuit.c: gc_garble` XOR handling |
| 4 | Homomorphic properties of secret sharing | `secret_sharing.c: sss_homomorphic_add` |
| 5 | Simulation-based security | `mpc_covert.c: mpc_verify_security_params` |
| 6 | Deterrence threshold economics | `mpc_covert.c: mpc_is_eps_sufficient_for_deterrence` |
| 7 | Binding vs Hiding (commitments) | `commitment.h` documentation |
| 8 | Perfect vs Computational security | `commitment.c: Pedersen` (perfect hiding) vs `Hash` (computational) |
| 9 | Verifiable Secret Sharing (VSS) | `secret_sharing.c: sss_verify_consistency` |
| 10 | Beaver triple multiplication | `mpc_covert.c: mpc_beaver_and` |

## L3: Mathematical Structures — Complete ✓

| # | Structure | Code Artifact |
|---|-----------|---------------|
| 1 | GF(p) finite field arithmetic | `secret_sharing.c: gf_add, gf_sub, gf_mul, gf_inv, gf_pow` |
| 2 | Polynomial ring over GF(p) | `secret_sharing.c: sss_shamir_share` (Horner's method) |
| 3 | Lagrange interpolation | `secret_sharing.c: sss_shamir_reconstruct` |
| 4 | Cyclic group G of prime order q | `oblivious_transfer.c: OT_TOY_P, OT_TOY_G` |
| 5 | Decisional Diffie-Hellman (DDH) | `oblivious_transfer.c: ot_bm_receiver_choose` |
| 6 | Boolean circuit DAG | `garbled_circuit.h: GC_BooleanCircuit, GC_CircuitGate` |
| 7 | AES-128 SPN structure | `garbled_circuit.c: aes_encrypt_block` (SubBytes, ShiftRows, MixColumns) |
| 8 | GF(2^8) — Rijndael field | `garbled_circuit.c: aes_sbox, aes_xtime` |
| 9 | Merkle-Damgård construction | `commitment.c: sha256_compress, sha256` |
| 10 | Toy Pedersen group | `commitment.c: commit_pedersen_create` |

## L4: Fundamental Theorems — Complete ✓

| # | Theorem | Verification |
|---|---------|-------------|
| 1 | Aumann-Lindell Covert Security Theorem | `mpc_covert.c: mpc_detection_probability` — ε = 1 - C(C-s,k)/C(C,k) |
| 2 | Yao's Garbled Circuit Theorem (2PC) | `garbled_circuit.c: gc_garble, gc_evaluate` |
| 3 | Lindell-Pinkas Cut-and-Choose Theorem | `commitment.c: commit_cut_and_choose` — commitment-before-challenge |
| 4 | Shamir's Secret Sharing Theorem | `secret_sharing.c: sss_shamir_share` — info-theoretic security |
| 5 | Kilian's OT Completeness Theorem | `oblivious_transfer.c` — OT complete for 2PC |
| 6 | IKNP OT Extension Theorem | `oblivious_transfer.c: ot_extend_iknp` |
| 7 | Pedersen Commitment Binding/Hiding | `commitment.c: commit_pedersen_create` — perfect hiding, computational binding |
| 8 | No Perfectly Hiding AND Binding | `commitment.h` — documented impossibility result |
| 9 | MPC from Secret Sharing (BGW Theorem) | `secret_sharing.c: sss_homomorphic_add` — linear ops free |
| 10 | Beaver Triple Correctness | `mpc_covert.c: mpc_beaver_and` — z = x AND y from shares |

## L5: Algorithms/Methods — Complete ✓

| # | Algorithm | Code Artifact |
|---|-----------|---------------|
| 1 | Extended Euclidean Algorithm | `secret_sharing.c: gf_inv` |
| 2 | Binary Exponentiation (square-multiply) | `secret_sharing.c: gf_pow` |
| 3 | Miller-Rabin Primality Test | `secret_sharing.c: gf_is_prime` |
| 4 | Horner's Polynomial Evaluation | `secret_sharing.c: sss_shamir_share` |
| 5 | Lagrange Interpolation | `secret_sharing.c: sss_shamir_reconstruct` |
| 6 | Bellare-Micali OT (DDH-based) | `oblivious_transfer.c: ot_bm_receiver_choose, ot_bm_sender_respond` |
| 7 | Naor-Pinkas OT (Random Oracle) | `oblivious_transfer.c: ot_np_execute` |
| 8 | IKNP OT Extension | `oblivious_transfer.c: ot_extend_iknp` |
| 9 | AES-128 Encryption | `garbled_circuit.c: aes_encrypt_block` |
| 10 | AES Key Expansion (Rijndael schedule) | `garbled_circuit.c: aes_key_expand` |
| 11 | Garbled Circuit Construction | `garbled_circuit.c: gc_garble` |
| 12 | Garbled Circuit Evaluation (point-permute) | `garbled_circuit.c: gc_evaluate` |
| 13 | Cut-and-Choose Verification | `garbled_circuit.c: gc_verify_opened` |
| 14 | Majority Vote (Byzantine agreement) | `garbled_circuit.c: gc_majority_vote` |
| 15 | SHA-256 (NIST FIPS 180-4) | `commitment.c: sha256` |
| 16 | Fisher-Yates Shuffle | `commitment.c: commit_select_check_indices` |
| 17 | Beaver Triple Generation | `mpc_covert.c: mpc_beaver_triple_generate` |
| 18 | Binomial Coefficient Computation | `mpc_covert.c: binomial_coefficient` |
| 19 | Binary Search for Optimal k | `mpc_covert.c: mpc_optimal_check_count` |

## L6: Canonical Problems — Complete ✓

| # | Problem | Code Artifact |
|---|---------|---------------|
| 1 | Yao's Millionaires' Problem | `mpc_covert.c: mpc_secure_compare`, `examples/example_millionaire.c` |
| 2 | Secure Auction | `examples/example_auction.c` |
| 3 | Private Set Intersection | `mpc_covert.c: mpc_secure_set_intersection_size`, `examples/example_psi.c` |
| 4 | Secure AND (Beaver triple) | `mpc_covert.c: mpc_beaver_and` |
| 5 | Secure Comparison Circuit | `mpc_covert.c: mpc_secure_compare` |

## L7: Applications — Partial+ ✓

| # | Application | Code Artifact |
|---|-------------|---------------|
| 1 | Privacy-Preserving Auctions | `examples/example_auction.c` — Danish sugar beet auction (Bogetoft 2009) |
| 2 | Private Contact Tracing / Genomic PSI | `examples/example_psi.c` — COVID-19 exposure notification, GWAS |
| 3 | Deterrence Economics (rational adversary) | `mpc_covert.c: mpc_is_eps_sufficient_for_deterrence` |
| 4 | Ad Tech Conversion Measurement | `examples/example_psi.c` — documented application |
| 5 | HIPAA-Compliant Data Sharing | `examples/example_psi.c` — documented regulatory context |

## L8: Advanced Topics — Partial+ ✓

| # | Topic | Code Artifact |
|---|-------|---------------|
| 1 | Cut-and-Choose Analysis (statistical soundness) | `mpc_covert.c: mpc_detection_probability` |
| 2 | OT Extension (symmetric-crypto only) | `oblivious_transfer.c: ot_extend_iknp` |
| 3 | Free-XOR Garbled Circuit Optimization | `garbled_circuit.c: gc_garble` XOR gate handling |
| 4 | Point-and-Permute (Beaver-Micali-Rogaway) | `garbled_circuit.c: gc_evaluate` color bit indexing |
| 5 | Rational Adversary Game Theory | `mpc_covert.c: mpc_required_epsilon` |

## L9: Research Frontiers — Partial ✓

| # | Topic | Status |
|---|-------|--------|
| 1 | Covert security with public verifiability (Asharov-Orlandi 2012) | Documented |
| 2 | LEGO-like cut-and-choose (Nielsen-Orlandi 2009) | Documented |
| 3 | Authenticated garbling (Wang et al., CCS 2017) | Documented |
| 4 | Homomorphic encryption + garbled circuits hybrid | Documented |
| 5 | Post-quantum secure MPC (lattice-based OT) | Documented |
