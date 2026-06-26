# mini-verifiable-secret-sharing — Knowledge Graph

## L1: Definitions

| Concept | C Type | Lean Definition | Status |
|---------|--------|----------------|--------|
| Secret Share | `ShamirShare`, `FeldmanShare`, `PedersenShare` | -- | Complete |
| Verifiable Secret Sharing | `VSSSchemeType`, `FeldmanScheme`, `PedersenScheme` | -- | Complete |
| Commitment | `Commitment`, `FeldmanCommit`, `PedersenCommit` | -- | Complete |
| Threshold Scheme | `threshold` field in all scheme types | -- | Complete |
| Dealer | implicit (function that creates shares) | -- | Complete |
| Participant | `VSSParticipant` | -- | Complete |
| PVSS | `PVSSScheme` | -- | Complete |
| DKG | `DKGResult` | -- | Complete |
| Threshold Signature | `ThresholdSignature` | -- | Complete |

## L2: Core Concepts

| Concept | Implementation | Status |
|---------|---------------|--------|
| t-of-n Threshold | `shamir.c` — Shamir threshold sharing | Complete |
| Perfect (Info-Theoretic) Secrecy | `shamir_is_perfectly_secure()` | Complete |
| Computational Privacy | `feldman_is_computationally_private()` | Complete |
| Perfect Hiding | `pedersen_is_perfectly_hiding()` — Pedersen commitments | Complete |
| Computational Binding | `pedersen_is_computationally_binding()` | Complete |
| Public Verification | `feldman_verify_share()`, `pedersen_verify_share()` | Complete |
| Proactive Security | `proactive_refresh()` — periodic share refresh | Complete |
| Asynchronous Agreement | `avss_termination_guarantee()` — n ≥ 3f+1 | Complete |
| Dynamic Threshold | `dynamic_vss_increase/decrease_threshold()` | Complete |
| Homomorphic Properties | `shamir_add_shares()`, `commit_add()` | Complete |

## L3: Mathematical Structures

| Structure | Implementation | Status |
|-----------|---------------|--------|
| Finite Field GF(p) | `finite_field.h/c` — full arithmetic | Complete |
| Polynomial Ring GF(p)[x] | `polynomial.h/c` — degree, coeffs, evaluation | Complete |
| Lagrange Basis Polynomials | `poly_lagrange_basis()` | Complete |
| Extended Euclidean Algorithm | `gf_gcd_extended()` — Bezout coefficients | Complete |
| Quadratic Residues | `gf_legendre()`, `gf_is_quadratic_residue()` | Complete |
| Cyclic Group Z_p* | `gf_primitive_root()`, `gf_is_generator()` | Complete |
| Pedersen Commitment Group | `pedersen_commit_compute()` — dual-generator | Complete |
| RSA Group (Fujisaki-Okamoto) | `commit_fo_create()` — integer commitment | Complete |

## L4: Fundamental Theorems

| Theorem | Verification | Status |
|---------|-------------|--------|
| Lagrange Interpolation Theorem | `poly_lagrange_interpolate_at_zero()` — unique degree < k poly | Complete |
| Fermat's Little Theorem | `gf_inv()` via EEA, `gf_pow()` verification | Complete |
| Chinese Remainder Theorem | `gf_crt()`, `gf_crt_multi()` | Complete |
| Euler's Criterion | `gf_legendre()` — (a|p) ≡ a^{(p-1)/2} mod p | Complete |
| Feldman VSS Correctness | g^{f(i)} ≡ ∏ C_j^{i^j} — verified in tests | Complete |
| Pedersen VSS Perfect Hiding | ∀ m, ∃! r: g^m h^r = C — `pedersen_is_perfectly_hiding()` | Complete |
| AVSS Termination | n ≥ 3f + 1 — Bracha broadcast bound | Complete |

## L5: Algorithms/Methods

| Algorithm | Implementation | Complexity |
|-----------|---------------|------------|
| Horner's Method | `poly_eval_horner()` | O(degree) |
| Lagrange Interpolation | `poly_lagrange_interpolate()` | O(k^2) |
| Extended Euclidean Algorithm | `gf_gcd_extended()` | O(log p) |
| Square-and-Multiply | `gf_pow()` | O(log exponent) |
| Constant-Time Exponentiation | `gf_pow_safe()` | O(log exponent) |
| Tonelli-Shanks sqrt | `gf_sqrt()` | O(log^2 p) |
| Miller-Rabin Primality | `gf_is_prime_miller_rabin()` | O(k log^3 n) |
| Feldman Commitment Computation | `feldman_commit_compute()` | O(t log p) |
| Pedersen Dual-Polynomial VSS | `pedersen_distribute()` | O(n t log p) |
| Joint Feldman DKG | `dkg_joint_feldman()` | O(n^2 t log q) |
| Batch Verification | `feldman_verify_batch()`, `pedersen_verify_batch()` | O(m t log p) |

## L6: Canonical Problems

| Problem | Example | Status |
|---------|---------|--------|
| Secret Sharing | `example_shamir.c` — full Shamir workflow | Complete |
| VSS Comparison | `example_feldman_pedersen.c` — Feldman vs Pedersen | Complete |
| Threshold Cryptography | `example_dkg_threshold.c` — DKG + signing | Complete |

## L7: Applications

| Application | Implementation | Status |
|-------------|---------------|--------|
| Distributed Key Generation | `dkg_joint_feldman()` — foundation for threshold crypto | Complete |
| Threshold Signatures | `threshold_sign()` + `threshold_verify()` | Complete |
| Homomorphic Commitments | `commit_add()`, `commit_scalar_mul()` — MPC over commitments | Complete |
| Homomorphic Secret Sharing | `shamir_add_shares()` — MPC over shares | Complete |

## L8: Advanced Topics

| Topic | Implementation | Status |
|-------|---------------|--------|
| PVSS (Publicly Verifiable) | `pvss_*` functions — Stadler 1996 | Complete |
| Proactive Secret Sharing | `proactive_*` functions — Herzberg et al. 1995 | Complete |
| Asynchronous VSS | `avss_*` functions — Canetti-Rabin 1993 | Complete |
| Dynamic VSS | `dynamic_vss_*` functions — mutable threshold/parties | Complete |
| Non-Interactive ZK Proofs | `feldman_prove_correct_sharing()` — NI-HVZKP | Complete |

## L9: Research Frontiers

| Direction | Documentation | Status |
|-----------|--------------|--------|
| Post-Quantum VSS | vss_advanced.c comments — lattice-based VSS | Partial |
| Quantum-Secure Commitments | commitments.c comments — hash-based → PQ | Partial |
