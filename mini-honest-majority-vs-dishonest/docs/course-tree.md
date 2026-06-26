# Course Tree — Honest Majority vs Dishonest Majority MPC

## Prerequisites (what this module depends on)

```
Finite Fields GF(p)
├── Modular arithmetic (add, sub, mul, inv)
├── Polynomial interpolation (Lagrange)
└── Extended Euclidean algorithm (binary GCD)

Secret Sharing
├── Shamir (t,n)-threshold scheme
├── Additive secret sharing
└── Replicated secret sharing (3-party)

Cryptographic Primitives (for dishonest majority)
├── Oblivious Transfer (1-out-of-2 OT)
├── Pseudo-Random Functions (PRF)
├── One-Way Functions (computational assumptions)
└── Commitments (for VSS/malicious model)

Complexity Theory
├── Information-theoretic vs computational security
├── Simulation-based security definitions
└── Impossibility results (Cleve, Impagliazzo-Rudich)
```

## Dependents (what depends on this module)

```
This Module
├── mini-garbled-circuits-yao
├── mini-gmw-bgw-ccd-protocols
├── mini-mpc-with-covert-security
├── mini-oblivious-transfer-rabin
├── mini-secret-sharing-shamir
├── mini-universal-composability
└── mini-verifiable-secret-sharing
```

## Learning Path

1. Start with finite field arithmetic (`mpc_core.c`: `mpcf_add`, `mpcf_mul`, `mpcf_inv`)
2. Understand secret sharing (`secret_sharing.c`: Shamir, additive, replicated)
3. Study Information-Theoretic MPC with honest majority (`honest_majority.c`: BGW protocol)
4. Study Computational MPC with dishonest majority (`dishonest_majority.c`: GMW protocol)
5. Explore threshold cryptography applications (`threshold.c`: DKG, proactive, signatures)
