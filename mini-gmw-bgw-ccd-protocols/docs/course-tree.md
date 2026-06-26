# Course Tree — GMW · BGW · CCD Protocols

## Prerequisites

```
          [Group Theory / Finite Fields]
                    |
          [Secret Sharing (Shamir 1979)]
                    |
     ┌──────────────┼──────────────┐
     |              |              |
[Boolean Circuits] [Arithmetic C.] [Commitments & ZK]
     |              |              |
   [GMW 1987]    [BGW 1988]    [CCD Compiler]
     |              |              |
     └──────────────┼──────────────┘
                    |
         [Protocol Comparison & Selection]
                    |
     ┌──────────────┼──────────────┐
     |              |              |
 [Preprocessing] [Cut-&-Choose] [Applications]
  (Beaver 1991)   (LP 2007)     (Auction, PSI)
```

## Module Dependencies

### Depends On (from this project)
- `mini-complexity-foundations` — P, NP definitions
- Boolean circuit model
- Finite field arithmetic

### Required By
- `mini-ip-pspace` — interactive proofs (Σ-protocols)
- `mini-pcp-theorem` — PCP as compiler
- Applied MPC systems

## Knowledge Path

```
1. L1: What is MPC? Parties, inputs, outputs, privacy, correctness
2. L2: Security models — info-theoretic vs computational, threshold adversaries
3. L3: Mathematical tools — GF(p), polynomials, Lagrange interpolation
4. L4: Core theorems — Shamir privacy/correctness, GMW/BGW security
5. L5: Algorithms — gate-by-gate evaluation, degree reduction, OT
6. L6: Canonical problems — millionaires, auction, PSI
7. L7: Applications — privacy-preserving computation in practice
8. L8: Advanced — VSS, preprocessing, SPDZ
9. L9: Frontiers — OT extension, FHE-based MPC, topology hiding
```
