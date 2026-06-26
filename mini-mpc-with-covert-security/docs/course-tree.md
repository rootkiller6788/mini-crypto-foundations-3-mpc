# Course Dependency Tree — Mini-MPC-with-Covert-Security

## Prerequisites (What You Need Before This Module)

```
mini-complexity-foundations/
├── mini-p-np-np-completeness/     ← Complexity classes, reductions
├── mini-cook-levin-theorem/       ← Circuit-SAT, NP-completeness
└── mini-time-hierarchy-theorem/   ← Asymptotic analysis

mini-circuit-complexity/
├── mini-boolean-circuits-model/   ← Boolean circuit DAG, gate types
└── mini-circuit-sat-complexity/   ← Circuit satisfiability
```

## This Module's Position

```
mini-theory-of-computation/
  12. mini-crypto-foundations-3-mpc/
      mini-mpc-with-covert-security/    ← YOU ARE HERE
        └── Covers: Covert Security, MPC, GC, OT, SSS, Commitments
```

## Conceptual Prerequisites

| Concept | Where Covered | Required For |
|---------|--------------|--------------|
| Boolean circuits (DAG model) | mini-boolean-circuits-model | Garbled circuit construction |
| Polynomial time / NP | mini-p-np-np-completeness | Understanding MPC complexity |
| Finite fields GF(p) | mini-boolean-circuits-model | Shamir secret sharing |
| Asymptotic complexity | mini-time-hierarchy-theorem | Algorithm analysis |
| Modular arithmetic | Basic number theory | GF(p) operations, RSA-like constructions |
| Probability theory | Basic statistics | Detection probability analysis |
| Game theory (basic) | Economics | Rational adversary model |

## What This Module Enables (Downstream)

```
This module is a prerequisite for:
├── Computation on encrypted data (FHE)
├── Zero-knowledge proofs for MPC
├── Malicious-secure MPC (GMW compiler)
├── SPDZ/BDOZ MAC-based MPC
├── Post-quantum MPC
└── Real-world MPC deployments (Boston wage gap, Danish beets, COVID tracing)
```

## Learning Path

```
1. GF(p) arithmetic           → secret_sharing.c: gf_add..gf_pow
2. Shamir secret sharing      → secret_sharing.c: sss_shamir_share
3. Additive sharing           → secret_sharing.c: sss_additive_share
4. Homomorphic operations     → secret_sharing.c: sss_homomorphic_add
5. Hash functions (SHA-256)   → commitment.c: sha256
6. Hash commitments           → commitment.c: commit_hash_create
7. Pedersen commitments       → commitment.c: commit_pedersen_create
8. Cut-and-choose commit      → commitment.c: commit_cut_and_choose
9. DDH toy group              → oblivious_transfer.c: OT_TOY_P
10. Bellare-Micali OT         → oblivious_transfer.c: ot_bm_*
11. Naor-Pinkas OT            → oblivious_transfer.c: ot_np_execute
12. IKNP OT Extension         → oblivious_transfer.c: ot_extend_iknp
13. AES-128                   → garbled_circuit.c: aes_*
14. Boolean circuit DAG       → garbled_circuit.c: gc_circuit_create
15. Garbled circuit construct → garbled_circuit.c: gc_garble
16. Garbled circuit evaluate  → garbled_circuit.c: gc_evaluate
17. Cut-and-choose verify     → garbled_circuit.c: gc_verify_opened
18. Detection probability     → mpc_covert.c: mpc_detection_probability
19. Covert MPC protocol       → mpc_covert.c: mpc_execute
20. Post-execution audit      → mpc_covert.c: mpc_audit
21. Deterrence economics      → mpc_covert.c: mpc_is_eps_sufficient
```

## Dependency Graph (Internal to this Module)

```
secret_sharing.h ─────────────────────────────────────────────────
  │                                                                 │
  ├── secret_sharing.c (GF(p), Shamir, additive, homomorphic)      │
  │       │                                                         │
  │       ├── commitment.c ──────────────────────────────────────  │
  │       │       (SHA-256, hash commits, Pedersen commits)        │
  │       │                                                         │
  │       └── oblivious_transfer.c ─────────────────────────────  │
  │               (BM-OT, NP-OT, IKNP extension)                   │
  │                                                                 │
  ├── garbled_circuit.c (AES-128, Yao GC, cut-and-choose) ───────  │
  │                                                                 │
  └── mpc_covert.c (protocol, detection prob, deterrence) ───────  │
                                                                     │
commitment.h ──────────────────────────────────────────────────────
garbled_circuit.h ─────────────────────────────────────────────────
oblivious_transfer.h ──────────────────────────────────────────────
mpc_covert.h ──────────────────────────────────────────────────────
```
