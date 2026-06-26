# Knowledge Graph: mini-oblivious-transfer-rabin

## L1 - Definitions

| ID | Definition | Implementation |
|----|-----------|---------------|
| L1.1 | Rabin OT (1981): 2-party protocol, bit transfer with 1/2 prob | src/ot_rabin.c: rabin_ot_execute_full() |
| L1.2 | 1-out-of-2 OT (EGL 1985): (m0,m1), choice sigma | include/ot_core.h: OTVariant OT_ONE_OF_TWO |
| L1.3 | 1-out-of-n OT: n messages, index i | include/ot_core.h: OTVariant OT_ONE_OF_N |
| L1.4 | OT Transcript: complete protocol message trace | include/ot_core.h: OTTranscript |
| L1.5 | OT Message: byte-level message container | include/ot_core.h: OTMessage |
| L1.6 | OT Result: success/error enumeration | include/ot_core.h: OTResult |

## L2 - Core Concepts

| ID | Concept | Implementation |
|----|---------|---------------|
| L2.1 | Semi-honest security model | include/ot_core.h: OT_SEMI_HONEST |
| L2.2 | Malicious security model | include/ot_core.h: OT_MALICIOUS |
| L2.3 | Covert security model | include/ot_core.h: OT_COVERT |
| L2.4 | UC (Universal Composability) | include/ot_core.h: OT_UC |
| L2.5 | OT as complete for MPC (Kilian 88) | src/ot_core.c: ot_impossibility_demo() |
| L2.6 | Computational security foundations | src/ot_rabin.c: rabin_ot_explain() |

## L3 - Mathematical Structures

| ID | Structure | Implementation |
|----|-----------|---------------|
| L3.1 | Blum Integer: N = p*q, p,q = 3 mod 4 | include/ot_rabin.h: BlumInteger |
| L3.2 | Quadratic Residue modulo N | src/ot_rabin.c: blum_is_quadratic_residue() |
| L3.3 | Jacobi Symbol (a/N) | src/ot_rabin.c: blum_jacobi() |
| L3.4 | Multi-precision integers (32-bit limbs) | src/ot_rabin.c: BigInt internal struct |
| L3.5 | Modular arithmetic (add, mul, exp) | src/ot_rabin.c: bi_mod_add, bi_mod_mul_int, bi_mod_exp |
| L3.6 | Chinese Remainder Theorem (CRT) | src/ot_rabin.c: bn_mod_sqrt() |
| L3.7 | SHA-256 compression function | src/ot_crypto.c: sha256_compress() |
| L3.8 | RSA mathematical structure | include/ot_crypto.h: RSAKeyPair |
| L3.9 | DDH group structure | include/ot_crypto.h: DDHGroup |

## L4 - Fundamental Laws & Theorems

| ID | Theorem | Proof/Validation |
|----|---------|-----------------|
| L4.1 | Rabin OT -> Factoring Reduction | src/ot_rabin.c: rabin_ot_explain() |
| L4.2 | RSA assumption (e-th roots hard) | src/ot_crypto.c: rsa_encrypt/decrypt |
| L4.3 | DDH assumption (decisional DH) | include/ot_crypto.h: DDH section |
| L4.4 | OT impossibility in IT setting | src/ot_core.c: ot_impossibility_demo() |
| L4.5 | IKNP security (correlation-robust hash) | src/ot_extension.c: IKNP protocol |
| L4.6 | Commitment binding from collision resistance | src/ot_crypto.c: ot_commit_open() |

## L5 - Algorithms & Methods

| ID | Algorithm | Implementation |
|----|-----------|---------------|
| L5.1 | Blum Integer Generation (prime generation) | src/ot_rabin.c: blum_generate() |
| L5.2 | Miller-Rabin Primality Test | src/ot_rabin.c: bi_miller_rabin() |
| L5.3 | Binary exponentiation (square-and-multiply) | src/ot_rabin.c: bi_mod_exp() |
| L5.4 | Tonelli-Shanks modular square root | src/ot_rabin.c: bi_mod_sqrt_int() |
| L5.5 | Extended Euclidean Algorithm (GCD) | src/ot_rabin.c: bi_gcd() |
| L5.6 | Rabin OT 3-round protocol | src/ot_rabin.c: rabin_ot_execute_full() |
| L5.7 | SHA-256 hash (Merkle-Damgard) | src/ot_crypto.c: ot_hash_*() |
| L5.8 | CTR-mode PRG from hash | src/ot_crypto.c: ot_prg_bytes() |
| L5.9 | Pedersen-style commitment | src/ot_crypto.c: ot_commit() |
| L5.10 | RSA key generation | src/ot_crypto.c: rsa_keygen() |
| L5.11 | DDH group exponentiation | src/ot_crypto.c: ddh_group_exp() |
| L5.12 | IKNP OT Extension (matrix construction) | src/ot_extension.c: ot_ext_sender_prepare() |

## L6 - Canonical Problems

| ID | Problem | Implementation |
|----|---------|---------------|
| L6.1 | Execute Rabin OT protocol | src/ot_rabin.c: rabin_ot_execute_full() |
| L6.2 | 1-out-of-2 OT via OT core | src/ot_core.c: ot_sender_execute() |
| L6.3 | OT Extension from k to m OTs | src/ot_extension.c: IKNP protocol |
| L6.4 | Statistical analysis of Rabin OT | examples/example_rabin_ot.c |

## L7 - Applications

| ID | Application | Implementation |
|----|------------|---------------|
| L7.1 | Yao Garbled Circuit 2PC | src/ot_extension.c: ot_garbled_prepare_labels() |
| L7.2 | Secure Function Evaluation (via OT) | src/ot_extension.c: ot_garbled_evaluate_input() |
| L7.3 | OT Extension Efficiency Analysis | src/ot_extension.c: ot_ext_efficiency_report() |
| L7.4 | Private Set Intersection (foundation) | include/ot_extension.h: OT extension for PSI |

## L8 - Advanced Topics

| ID | Topic | Implementation |
|----|-------|---------------|
| L8.1 | Random OT | src/ot_extension.c: ot_random_generate() |
| L8.2 | Correlated OT (f(m0) = m1) | src/ot_extension.c: ot_correlated_send() |
| L8.3 | RSA cryptosystem | src/ot_crypto.c: rsa_keygen/encrypt/decrypt/sign |
| L8.4 | DDH-based OT framework | src/ot_crypto.c: ddh_group_create/exp |
| L8.5 | UC-secure OT framework | include/ot_core.h: OT_UC model |

## L9 - Research Frontiers

| ID | Topic | Status |
|----|-------|--------|
| L9.1 | Post-quantum OT (LWE-based) | Documented, architecture supports |
| L9.2 | Rate-1 OT | Noted in extension architecture |
| L9.3 | Laconic OT | Protocol interfaces ready |
| L9.4 | Silent OT Extension | Architecture supports batch OT |
| L9.5 | OT in Quantum MPC | Extensible via OTVariant enum |
