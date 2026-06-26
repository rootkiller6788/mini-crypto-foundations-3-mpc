# Mini-Crypto-Foundations-III: Multi-Party Computation

**Graduate-level secure multi-party computation (MPC), from-scratch, zero-dependency C implementations covering the full stack from Shamir secret sharing and oblivious transfer through Yao's garbled circuits, GMW/BGW general protocols, honest/dishonest majority dichotomy, covert security, verifiable secret sharing, and universal composability.**

- **Textbooks**: Goldreich, *Foundations of Cryptography* Vol. II; Cramer-Damgård-Nielsen, *Secure Multiparty Computation and Secret Sharing*; Hazay-Lindell, *Efficient Secure Two-Party Protocols*
- **Courses**: MIT 6.876 Advanced Cryptography · Stanford CS355 Topics in Cryptography (MPC)

## Sub-Modules

| Sub-Module | Topics | Key Courses |
|---|---|---|
| [mini-secret-sharing-shamir](mini-secret-sharing-shamir/) | Shamir threshold secret sharing over GF(p), Lagrange interpolation, share generation and reconstruction, additively homomorphic shares for MPC | MIT 6.876 · Stanford CS355 |
| [mini-oblivious-transfer-rabin](mini-oblivious-transfer-rabin/) | Oblivious Transfer (Rabin 1981, EGL 1985), 1-out-of-2 OT, OT extension (IKNP), OT as atomic building block for two-party and multi-party MPC | MIT 6.876 · Stanford CS355 |
| [mini-garbled-circuits-yao](mini-garbled-circuits-yao/) | Yao's Garbled Circuit Protocol (1982/1986), Boolean circuit DAG representation, gate garbling, evaluator/garble roles, point-and-permute optimization | MIT 6.876 · Stanford CS355 |
| [mini-gmw-bgw-ccd-protocols](mini-gmw-bgw-ccd-protocols/) | GMW Protocol (Boolean circuits, STOC 1987), BGW Protocol (arithmetic circuits, STOC 1988), CCD compiler (semi-honest to malicious, STOC 2007), secret-sharing-based MPC | MIT 6.876 · Stanford CS355 |
| [mini-honest-majority-vs-dishonest](mini-honest-majority-vs-dishonest/) | Honest-majority MPC (BGW, CCD, information-theoretic security with t < n/2 or t < n/3), dishonest-majority MPC (GMW, Yao-based, computational security) | MIT 6.876 · Stanford CS355 |
| [mini-mpc-with-covert-security](mini-mpc-with-covert-security/) | Covert security model (Aumann-Lindell, TCC 2007), deterrent-based security with explicit detection probability ε, cryptographic commitment schemes for covert-secure MPC | MIT 6.876 · Stanford CS355 |
| [mini-verifiable-secret-sharing](mini-verifiable-secret-sharing/) | Verifiable Secret Sharing (VSS), Feldman VSS over GF(p), Pedersen commitments, commitment-based verifiability, applications to ZK proofs and auction protocols | MIT 6.876 · Stanford CS355 |
| [mini-universal-composability](mini-universal-composability/) | Universal Composability (UC) Framework (Canetti 2001/2020), ideal functionality F, UC-emulation, hybrid model, universal composition theorem, CRS model | MIT 6.876 · Stanford CS355 |

## Design Philosophy

1. **Zero-Dependency C** — Every protocol is implemented in C99/C11 with only `libc` and `libm`. No external cryptographic libraries, no OpenSSL, no GMP. Finite-field arithmetic, pseudorandom generation, and cryptographic primitives are all built from scratch.

2. **Mathematical Rigor** — Each module formalizes L1 definitions (data structures, protocol roles, security parameters), L3 mathematical structures (GF(p) arithmetic, polynomial ring operations, circuit DAG topologies), L4 fundamental laws (Shamir correctness, OT security definition, UC composition theorem), and L5 algorithmic methods (garbling, share reconstruction, commitment/opening).

3. **Progressive Complexity** — The module ordering reflects the dependency chain of MPC theory: secret sharing (Shamir) → oblivious transfer (Rabin) → two-party computation (Yao) → general multi-party (GMW, BGW) → security models (honest/dishonest majority, covert) → advanced verification (VSS) → modular design (UC). Each sub-module builds on definitions established earlier.

4. **Executable Verification** — Every sub-module compiles with `make` and validates correctness with `make test`. Benchmarks measure protocol overhead, communication complexity, and computation cost. No dead code; every implementation is testable and runnable.

## Building

```bash
cd mini-secret-sharing-shamir && make && make test
cd ../mini-oblivious-transfer-rabin && make && make test
cd ../mini-garbled-circuits-yao && make && make test
cd ../mini-gmw-bgw-ccd-protocols && make && make test
cd ../mini-honest-majority-vs-dishonest && make && make test
cd ../mini-mpc-with-covert-security && make && make test
cd ../mini-verifiable-secret-sharing && make && make test
cd ../mini-universal-composability && make && make test
```

## Project Structure

```
mini-crypto-foundations-3-mpc/
├── mini-secret-sharing-shamir/       # Shamir threshold secret sharing over GF(p), Lagrange interpolation
├── mini-oblivious-transfer-rabin/    # Oblivious Transfer (Rabin 1981), EGL, IKNP OT extension
├── mini-garbled-circuits-yao/        # Yao's garbled circuits, Boolean circuit DAG, point-and-permute
├── mini-gmw-bgw-ccd-protocols/       # GMW Boolean, BGW arithmetic, CCD semi-honest→malicious compiler
├── mini-honest-majority-vs-dishonest/ # t < n/2 honest-majority vs computational dishonest-majority
├── mini-mpc-with-covert-security/    # Covert security model, detection probability ε, deterrent-based MPC
├── mini-verifiable-secret-sharing/   # Feldman VSS, Pedersen commitments, commitment-based verifiability
└── mini-universal-composability/     # UC framework, ideal functionality, hybrid model, composition theorem
```

## License

MIT
