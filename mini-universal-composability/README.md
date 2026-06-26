# mini-universal-composability

## Module Status: COMPLETE

- L1 Definitions: Complete
- L2 Core Concepts: Complete
- L3 Mathematical Structures: Complete
- L4 Fundamental Laws: Complete
- L5 Algorithms/Methods: Complete
- L6 Canonical Problems: Complete
- L7 Applications: Complete (TLS 1.3 composition, commitment demo)
- L8 Advanced Topics: Partial (Joint-state composition, equivocation)
- L9 Research Frontiers: Partial (Post-quantum UC, GUC documented)

**include/ + src/ total lines: 6143** ( 3000)

## Overview

Implementation of the **Universal Composability (UC) framework** by Ran Canetti (FOCS 2001, J.ACM 2020). The UC framework provides a mathematically rigorous definition of cryptographic security that is preserved under arbitrary composition.

### Core Theorem

**pi UC-emulates phi** iff for every PPT adversary A there exists a PPT simulator S such that no PPT environment Z can distinguish:

`
|Pr[Z(EXEC[pi, A, Z]) = 1] - Pr[Z(EXEC[phi, S, Z]) = 1]| <= negl(lambda)
`

### Universal Composition Theorem

If rho UC-emulates G, and pi UC-emulates F in the G-hybrid model, then:
`
pi^{G/rho} UC-emulates F
`

## File Structure

`
include/
  uc_framework.h    -- Core types: PID, SID, Message, Environment Z (482 lines)
  uc_itm.h          -- Interactive Turing Machine definitions (378 lines)
  uc_ideal.h        -- Ideal functionalities: F_CRS, F_OT, F_Com, F_ZK, F_BC,
                       F_SMT, F_CP, F_COIN, F_MPC (453 lines)
  uc_simulator.h    -- Simulator S, dummy adversary, extraction, equivocation (383 lines)
  uc_composition.h   -- Composition theorem, hybrid model, JUC, GUC (411 lines)
  uc_protocols.h    -- Protocol types: pi_COM, pi_OT, pi_ZK, pi_COIN, pi_MPC,
                       pi_AUTH (462 lines)

src/
  uc_framework.c    -- Core implementation: SID, PID, Environment, corruption,
                       statistics, PRG (413 lines)
  uc_itm.c          -- ITM state machine, tapes, transitions, message I/O (433 lines)
  uc_ideal.c        -- All ideal functionalities implementation (519 lines)
  uc_simulator.c    -- Simulator, dummy adversary, extraction, equivocation (375 lines)
  uc_composition.c   -- Composition graph, bounds, proof, UC theorem (385 lines)
  uc_protocols.c    -- Protocol implementations: commitment, OT, ZK, coin-toss,
                       MPC (GMW), authenticated channels (609 lines)
  uc_commitment.c   -- Full UC-secure commitment scheme with equivocation demo (246 lines)
  uc_zero_knowledge.c -- UC-secure NIZK (Groth-Sahai paradigm) with demo (300 lines)
  uc_mpc.c          -- GMW MPC protocol with boolean circuit evaluation demo (294 lines)

tests/
  test_framework.c  -- 15 tests for core framework
  test_ideal.c      -- 7 tests for ideal functionalities
  test_composition.c -- 7 tests for composition theorem

examples/
  example_commitment.c  -- UC commitment: CRS setup, commit, open, equivocation
  example_coin_tossing.c -- 4-party coin-tossing with cheating detection
  example_mpc.c         -- GMW protocol: boolean circuit evaluation (8 test vectors)
`

Total: 6143 lines in include/ + src/

## Knowledge Coverage

### L1: Definitions — Complete
- Interactive Turing Machine (ITM): finite control, tapes, transition function
- Environment Z: input provider, output observer, distinguishing bit
- Protocol pi: set of party ITMs following a specification
- Adversary A: controls network, corrupts parties
- Ideal functionality F: trusted third party
- Simulator S: ideal-world adversary
- UC-emulation: forall A exists S forall Z, views are indistinguishable
- Session ID (SID), Party ID (PID)
- Corruption model: static, adaptive, semi-honest, malicious, covert

### L2: Core Concepts — Complete
- Probabilistic Polynomial-Time (PPT) ITM
- Computational indistinguishability
- Negligible function: mu(lambda) = lambda^{-omega(1)}
- Hybrid model (F-hybrid): protocol with ideal oracle access
- Dummy adversary: minimal adversary giving Z full network control
- Statistical distance and advantage estimation
- Polynomial-time preservation under composition

### L3: Mathematical Structures — Complete
- State machine (Q, Sigma, delta, q0, q_accept, q_reject) for ITMs
- Tape model: input, output, communication, random, work tapes
- Message type algebra: INPUT, OUTPUT, PROTOCOL, CORRUPT, etc.
- Activation schedule: sequential, message-driven
- Group parameters: cyclic group G of prime order q
- Boolean circuit DAG representation for MPC
- FNV-1a hash function for identifier generation
- PCG-style PRG for random tape simulation

### L4: Fundamental Laws — Complete
- **UC Composition Theorem** (Canetti 2001):
  rho |- G, pi^G |- F => pi^{G/rho} |- F
- **Dummy Adversary Theorem**: Security against dummy A => security for all A
- **Joint-State UC Theorem** (Canetti & Rabin, CRYPTO 2003):
  Multiple sessions with shared state preserve UC security
- **Hybrid argument**: Replace components one at a time, bound total advantage
- **Cleve bound**: No fair coin-tossing without honest majority in plain model
- **Pedersen commitment**: Perfectly hiding, computationally binding under DLOG

### L5: Algorithms/Methods — Complete
- Pedersen commitment: Com(v; r) = g^v * h^r
- Naor-Pinkas OT: DDH-based 1-out-of-2 OT in CRS model
- Groth-Sahai NIZK: dual-mode CRS, witness-indistinguishable proofs
- GMW protocol: boolean circuit secure evaluation
  - XOR gates: free (local computation)
  - AND gates: OT-based interaction
  - NOT gates: free
- Blum coin-tossing: commit-then-reveal paradigm
- Sigma protocol compilation to NIZK via Fiat-Shamir
- Equivocation technique: trapdoor-based commitment opening
- Extraction technique: witness recovery from adversary messages
- Simulation strategies: black-box, straight-line, rewinding
- Authenticated channel: DH key exchange + HMAC authentication

### L6: Canonical Problems — Complete
- **Commitment**: UC-secure in F_CRS-hybrid (Pedersen)
- **Oblivious Transfer**: UC-secure 1-out-of-2 OT
- **Zero-Knowledge Proof**: UC-secure NIZK for NP
- **Coin-Tossing**: Multi-party fair coin via commit-and-reveal
- **Secure Multi-Party Computation**: General MPC from OT (GMW)
- **Authenticated Channels**: Secure message transmission from PKI

### L7: Applications — Complete
- **TLS 1.3 Handshake Analysis**: Decomposition into key exchange,
  authentication, key derivation, record layer sub-protocols
- **UC Commitment Demo**: Full protocol execution with simulator equivocation
- **Coin-Tossing Demo**: 4-party protocol with cheating detection
- **MPC Demo**: GMW boolean circuit evaluation (8 test vectors)

### L8: Advanced Topics — Partial
- Joint-State UC (JUC): implemented, tested
- Generalized UC (GUC): documented, composition graph supports global setup
- Equivocation in UC proofs: implemented with trapdoor mechanism
- Extraction in UC proofs: implemented with transcript search
- Adaptive corruption: types defined, partial implementation

### L9: Research Frontiers — Partial (Documented)
- Post-quantum UC (PQ-UC): modular structure supports lattice-based replacement
- Global setup assumptions in UC: F_CRS model with composition support
- Concurrent general composition: framework support

## Key Definitions

`
M = (Q, Sigma, delta, q0, q_accept, q_reject)  -- ITM
EXEC[pi, A, Z](lambda, z) -> {0,1}              -- UC experiment
IDEAL[F, S, Z](lambda, z) -> {0,1}              -- Ideal experiment
UC-emulation: EXEC ≈ IDEAL                       -- Security definition
`

## Key Theorems

1. **Universal Composition Theorem** (Canetti 2001):
   For any PPT protocol rho that UC-emulates G, and any PPT protocol pi
   that UC-emulates F in the G-hybrid model, the composed protocol
   pi^{G/rho} UC-emulates F.

2. **Dummy Adversary Theorem**:
   If pi UC-emulates phi with respect to the dummy adversary, then pi
   UC-emulates phi with respect to any PPT adversary.

3. **GMW Theorem** (Goldreich-Micali-Wigderson 1987):
   If UC-secure OT exists, then UC-secure MPC exists for any PPT function.

## Nine-School Course Mapping

| School | Course | Topics Covered |
|--------|--------|---------------|
| MIT | 6.857 Applied Cryptography | MPC, UC security, GMW protocol |
| Stanford | CS355 Topics in Cryptography | UC framework, simulation-based security |
| Berkeley | CS276 Cryptography | Composition, ideal/real paradigm |
| CMU | 15-856 Advanced Cryptography | UC commitment, ZK proofs |
| Princeton | COS 551 Advanced Complexity | UC theorem, hybrid arguments |
| Caltech | CS 154 Limits of Computation | Cryptographic reductions |
| Cambridge | Part III Advanced Cryptography | UC framework, JUC |
| Oxford | Advanced Security | NIZK, Sigma protocols in UC |
| ETH | 263-4650 Advanced Cryptography | UC composition, GMW, OT |

## Build & Run

`ash
make            # Build and run all tests and examples
make test       # Run all tests (29 tests)
make examples   # Build examples
make run-examples  # Build and run all 3 examples
make clean      # Remove build artifacts
`

## Dependencies

- GCC (C11)
- Standard C library
- No external cryptographic library required (pedagogical implementation)

## Reference

- Canetti, R. "Universally Composable Security: A New Paradigm for Cryptographic Protocols." J. ACM 67(5), 2020.
- Canetti, R. "Universally Composable Security." FOCS 2001.
- Canetti, R. and Rabin, T. "Universal Composition with Joint State." CRYPTO 2003.
- Goldreich, O., Micali, S., Wigderson, A. "How to Play ANY Mental Game." STOC 1987.
- Pedersen, T.P. "Non-Interactive and Information-Theoretic Secure Verifiable Secret Sharing." CRYPTO 1991.
- Groth, J. and Sahai, A. "Efficient Non-interactive Proof Systems for Bilinear Groups." Eurocrypt 2008.
- Lindell, Y. "How to Simulate It — A Tutorial on the Simulation Proof Technique." 2017.
