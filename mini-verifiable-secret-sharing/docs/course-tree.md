# Course Tree — mini-verifiable-secret-sharing

## Dependency Tree

```
mini-verifiable-secret-sharing
│
├── finite_field.h/c              ← No dependencies (standalone)
│   └── Modular arithmetic, EEA, Legendre, CRT, Miller-Rabin
│
├── polynomial.h/c                ← depends on: finite_field
│   └── GF(p)[x] operations, Horner, Lagrange interpolation
│
├── shamir.h/c                    ← depends on: polynomial, finite_field
│   └── Secret sharing: share, reconstruct, verify
│
├── commitments.h/c               ← depends on: finite_field
│   └── Pedersen, Hash, ElGamal, FO commitment schemes
│
├── feldman.h/c                   ← depends on: polynomial, finite_field
│   └── Feldman VSS: DL-based commitments, public verification
│
├── pedersen.h/c                  ← depends on: polynomial, finite_field
│   └── Pedersen VSS: dual-poly, perfect hiding, info-theoretic
│
└── vss_advanced.h/c              ← depends on: feldman, pedersen, polynomial
    ├── PVSS                       ← depends on: polynomial
    ├── Proactive SS               ← depends on: polynomial
    ├── AVSS                       ← standalone (state machine)
    ├── Dynamic VSS                ← depends on: polynomial
    ├── DKG (Feldman)              ← depends on: feldman
    ├── DKG (Pedersen)             ← depends on: pedersen
    └── Threshold Signatures       ← depends on: DKG
```

## Learning Path

1. **Start with** `finite_field.c` — understand modular arithmetic, groups
2. **Then** `polynomial.c` — Lagrange interpolation, the math of secret sharing
3. **Then** `shamir.c` — the simplest secret sharing scheme
4. **Next** `commitments.c` — understand commitment schemes
5. **Then** `feldman.c` — VSS with computational privacy
6. **Then** `pedersen.c` — VSS with perfect (info-theoretic) privacy
7. **Finally** `vss_advanced.c` — advanced topics (PVSS, PSS, AVSS, DKG)

## Prerequisites

- Basic modular arithmetic (mod p)
- Polynomial evaluation (high school algebra)
- Group theory: cyclic groups, generators, discrete log
- Basic probability: entropy, information theory
