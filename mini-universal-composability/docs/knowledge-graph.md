# Knowledge Graph — mini-universal-composability

## L1: Definitions — Complete
- [x] Interactive Turing Machine (ITM): Q, Sigma, delta, q0, q_accept, q_reject
- [x] Environment Z: input provider, output observer, distinguishing bit
- [x] Protocol pi: set of party ITMs
- [x] Adversary A: network control, party corruption
- [x] Ideal Functionality F: trusted third party
- [x] Simulator S: ideal-world adversary
- [x] UC-emulation: EXEC approx IDEAL
- [x] Session ID (SID), Party ID (PID)
- [x] Corruption model: static, adaptive, semi-honest, malicious, covert
- [x] UC_Message, UC_MessageType

## L2: Core Concepts — Complete
- [x] Probabilistic Polynomial-Time (PPT) ITM
- [x] Computational indistinguishability
- [x] Negligible function: mu(lambda) = lambda^{-omega(1)}
- [x] Hybrid model (F-hybrid)
- [x] Dummy adversary
- [x] Statistical distance estimation
- [x] Polynomial-time bound verification

## L3: Mathematical Structures — Complete
- [x] ITM state machine (Q, Sigma, delta, q0)
- [x] Tape model: input, output, comm, random, work tapes
- [x] Message type algebra
- [x] Activation schedule
- [x] Group parameters: cyclic group G of prime order q
- [x] Boolean circuit DAG
- [x] FNV-1a hash
- [x] PCG-style PRG

## L4: Fundamental Laws — Complete
- [x] UC Composition Theorem (Canetti 2001)
- [x] Dummy Adversary Theorem
- [x] Joint-State UC Theorem (Canetti & Rabin 2003)
- [x] Hybrid argument
- [x] Cleve bound (coin-tossing impossibility)
- [x] Pedersen commitment: perfect hiding, computational binding

## L5: Algorithms/Methods — Complete
- [x] Pedersen commitment: Com(v; r) = g^v * h^r
- [x] Naor-Pinkas OT (DDH-based)
- [x] Groth-Sahai NIZK (dual-mode CRS)
- [x] GMW protocol: boolean circuit secure evaluation
- [x] Blum coin-tossing: commit-then-reveal
- [x] Sigma protocol to NIZK compilation
- [x] Equivocation technique
- [x] Extraction technique
- [x] Simulation strategies: black-box, straight-line, rewinding
- [x] Authenticated channel: DH + HMAC

## L6: Canonical Problems — Complete
- [x] Commitment: UC-secure in F_CRS-hybrid
- [x] Oblivious Transfer: 1-out-of-2 OT
- [x] Zero-Knowledge Proof: NIZK for NP
- [x] Coin-Tossing: multi-party fair coin
- [x] MPC: General secure computation from OT
- [x] Authenticated Channels from PKI

## L7: Applications — Complete
- [x] TLS 1.3 Handshake Analysis (decomposition)
- [x] UC Commitment Demo with equivocation
- [x] Coin-Tossing Demo with cheating detection
- [x] MPC Demo: GMW circuit evaluation

## L8: Advanced Topics — Partial
- [x] Joint-State UC (JUC)
- [x] Generalized UC (GUC): documented, graph support
- [x] Equivocation in UC proofs
- [x] Extraction in UC proofs
- [ ] Global setup with CRS composability
- [ ] Impossibility results in plain model

## L9: Research Frontiers — Partial
- [x] Post-quantum UC: structure supports lattice replacement
- [x] Global setup assumptions: F_CRS with composition
- [ ] Adaptive UC with erasures
- [ ] Concurrent general composition with full proof
- [ ] UC with super-polynomial time simulators