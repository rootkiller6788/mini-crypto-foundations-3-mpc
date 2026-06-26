# Knowledge Graph — GMW · BGW · CCD Protocols

## L1: Definitions

| Entry | C Implementation | Status |
|-------|-----------------|--------|
| MPC (Multi-Party Computation) | `MPCParty`, `MPCSecurityParams` in `mpc_common.h` | Complete |
| Adversary Models (Semi-Honest, Malicious, Covert) | `MPCAdversaryModel` enum | Complete |
| Boolean Circuit | `MPCCircuit`, `MPCGate`, `MPCWire` — DAG with AND/XOR/NOT | Complete |
| Arithmetic Circuit | `GATE_ADD`, `GATE_MULT`, `GATE_SCALAR` | Complete |
| Secret Sharing (Additive, XOR, Shamir, Replicated) | `AdditiveSharing`, `XORSharing`, `ShamirSharing`, `ReplicatedSharing` | Complete |
| Oblivious Transfer (1-out-of-4) | `GMWOTSession` in `gmw_protocol.h` | Complete |
| Commitment Scheme | `CCDCommitment`, `CCPedersenCommitment` | Complete |
| Zero-Knowledge Proof | `CCDSigmaProof` — Σ-protocol | Complete |
| Cut-and-Choose Compiler | `CCDCutAndChoose` | Complete |
| Beaver Triple | `CCDBeaverTriple` — preprocessing | Complete |

## L2: Core Concepts

| Concept | Coverage | Implementation |
|---------|----------|---------------|
| Security Model (Info-Theoretic vs Computational) | Complete | `mpc_security_params_init()` with `computational` flag |
| Honest Majority (t < n/2) vs Dishonest | Complete | Protocol comparison in `ccd_compare_protocols()` |
| GMW: XOR sharing + OT for AND | Complete | `gmw_evaluate_circuit()`, `gmw_eval_and_gate()` |
| BGW: Shamir sharing + degree reduction | Complete | `bgw_evaluate_circuit()`, `bgw_eval_mult_gate()` |
| CCD: Commitment + ZK compiler | Complete | `ccd_compiler_init()`, `ccd_sigma_prove_respond()` |
| Protocol Overhead Comparison | Complete | `ccd_compare_protocols()` |
| Online/Offline Decomposition | Complete | `ccd_preprocessing_create()`, `ccd_beaver_multiply()` |
| Simulatability (View Simulation) | Complete | `gmw_simulate_view()`, `bgw_simulate_view()` |

## L3: Mathematical Structures

| Structure | Representation | Status |
|-----------|---------------|--------|
| Finite Field GF(p) | `FieldElem` (uint64_t), mod p ops | Complete |
| Polynomial Ring F[x] | `ShamirSharing.coeffs[]` | Complete |
| Lagrange Interpolation | `shamir_lagrange_coefficient()`, `shamir_share_reconstruct()` | Complete |
| Boolean Algebra | `GATE_AND`, `GATE_XOR`, `GATE_NOT` | Complete |
| Σ-Protocol Structure | `CCDSigmaProof` (announce, challenge, response) | Complete |
| Pedersen Commitment Group | `CCD_BASE_G`, `CCD_BASE_H` | Complete |
| DAG Topological Sort | `mpc_circuit_compute_topological_order()` (Kahn) | Complete |

## L4: Fundamental Theorems

| Theorem | Statement | Code Verification |
|---------|-----------|-------------------|
| Shamir Privacy (1979) | t shares reveal nothing about secret | `shamir_share_validate()` |
| Shamir Correctness (1979) | t+1 shares reconstruct exactly | `shamir_share_reconstruct()` with Lagrange |
| GMW Semi-Honest Security | If OT is secure, GMW computes any f | `gmw_verify()` — output correctness |
| BGW Semi-Honest Security (t < n/2) | Perfect security for arithmetic circuits | `bgw_verify()` — wire-level verification |
| BGW Malicious Security (t < n/3) | With VSS, perfect malicious security | `bgw_malicious_init()` — t < n/3 check |
| CCD Compiler Soundness | Commitment + ZK → malicious security | `ccd_compiler_verify_input()`, `ccd_sigma_verify()` |
| Fermat's Little Theorem | a^{p-1} ≡ 1 mod p | `mpc_field_inv()` — uses a^{p-2} |
| Lagrange Interpolation | Degree-k poly from k+1 points | `shamir_lagrange_coefficient()` |

## L5: Algorithms/Methods

| Algorithm | Implementation | Complexity |
|-----------|---------------|------------|
| GMW Circuit Evaluation | `gmw_evaluate_circuit()` | O(\|C\|) OT calls |
| 1-out-of-4 OT for AND | `gmw_ot_sender_prepare()`, `gmw_ot_receiver_choose()` | O(1) per AND |
| BGW Circuit Evaluation | `bgw_evaluate_circuit()` | O(\|C\|·n²) per MULT |
| BGW Degree Reduction | `bgw_degree_reduce()` | O(n²) field ops |
| Shamir Share | `shamir_share_create()` | O(n·t) |
| Shamir Reconstruct (Lagrange) | `shamir_share_reconstruct()` | O(t²) |
| Cut-and-Choose Compile | `ccd_cut_and_choose_init()` | s = 2σ copies |
| Σ-Protocol Prove/Verify | `ccd_sigma_prove_respond()`, `ccd_sigma_verify()` | O(1) |
| Beaver Triple Preprocessing | `ccd_beaver_triple_generate()` | O(1) per triple |
| Beaver Online Multiply | `ccd_beaver_multiply()` | O(1) online |
| PSI via Polynomial | `ccd_psi_compute_intersection_size()` | O(\|A\|·\|B\|) |
| Topological Sort (Kahn) | `mpc_circuit_compute_topological_order()` | O(V+E) |

## L6: Canonical Problems

| Problem | Circuit | Example |
|---------|---------|---------|
| Yao's Millionaires' Problem | `mpc_circuit_create_millionaires()` | `example_millionaires.c` |
| Secure 2-to-1 Multiplexer | `mpc_circuit_create_mux()` | Used in GMW tests |
| Ripple-Carry Adder | `mpc_circuit_create_adder()` | `test_field_circuit.c` |
| 2-bit Multiplier | `mpc_circuit_create_multiplier()` | `test_field_circuit.c` |
| Arithmetic Average | `mpc_circuit_create_average()` | `example_bgw_auction.c` |
| Private Set Intersection | `ccd_psi_compute_intersection_size()` | `example_ccd_psi.c` |
| Sealed-Bid Auction | `ccd_auction_create()` / `ccd_auction_resolve()` | `example_ccd_psi.c` |

## L7: Applications

| Application | Protocol | Implementation |
|-------------|----------|---------------|
| Privacy-Preserving Auction | CCD | `CCDSealedBidAuction` — commit bids, resolve |
| Private Set Intersection (Healthcare) | CCD | `ccd_psi_compute_intersection_size()` — polynomial method |
| Secure Average Computation | BGW | `example_bgw_auction.c` — Shamir shares of bids |
| Secure Benchmarking | CCD | Commit + compare via circuit |

## L8: Advanced Topics

| Topic | Implementation | Status |
|-------|---------------|--------|
| Verifiable Secret Sharing (VSS) | `BGWMaliciousProtocol` with `use_vss` | Complete |
| Berlekamp-Welch Error Correction | `bgw_malicious_evaluate()` — conceptual | Partial |
| SPDZ-style Preprocessing | `CCDOfflinePreprocessing`, `CCDBeaverTriple` | Complete |
| Cut-and-Choose Security Analysis | `ccd_cut_and_choose_init()` with cheating prob | Complete |
| Information-Theoretic MACs | `mac_keys` in `CCDOfflinePreprocessing` | Partial |

## L9: Research Frontiers

| Topic | Status |
|-------|--------|
| Efficient OT Extension (IKNP) | Documented, not implemented |
| Homomorphic Encryption for MPC | Referenced in CDN/SPDZ |
| Garbled Circuit Optimizations (Half-Gates) | Referenced |
| Topology-Hiding MPC | Documented only |
| Sublinear-Communication MPC | Documented only |
