# mini-garbled-circuits-yao ? Yao's Garbled Circuits

**Two-party secure computation via boolean circuit garbling.**

## Module Status: COMPLETE 

- L1-L6: Complete
- L7: Complete (3 applications: 2PC protocol, OT input transfer, formula compilation)
- L8: Partial (4/5 advanced topics)
- L9: Partial (documented, simplified implementation)
- **include/ + src/: 4260 lines** ? 3000 
- **All 30/30 tests pass** (make test)

## Core Definitions

| Concept | Type | Description |
|---------|------|-------------|
| WireLabel | WireLabel | 128-bit random label representing wire value |
| WireEncoding | WireEncoding | Label + select bit for point-and-permute |
| BooleanCircuit | BooleanCircuit | DAG representation of boolean function |
| GarbledTable | GarbledTable | Encrypted truth table for one gate |
| Garbler | Garbler | Party constructing the garbled circuit |
| Evaluator | Evaluator | Party evaluating the garbled circuit |
| OTSession | OTSession | 1-out-of-2 Oblivious Transfer |

## Core Theorems

1. **Correctness**: gc_run_protocol() produces (x,y) with overwhelming probability
   - Guarantee: evaluator's decoded output matches direct circuit evaluation
   - Verified by: gc_verify_correctness()

2. **Semi-Honest Security**:
   - Garbler privacy: evaluator learns only (x,y) and its own input y
   - Evaluator privacy: garbler learns nothing about y (via OT)

3. **Point-and-Permute Correctness**: Select bits p_w^0 ? p_w^1 ensure unique row identification

4. **Free-XOR Invariant**: For XOR gates, k_c^0 = k_a^0 XOR k_b^0, k_c^1 = k_c^0 XOR R

## Core Algorithms

| Algorithm | Method | Reference |
|-----------|--------|-----------|
| Classic Garbling | 4 rows, trial decryption | Yao (FOCS 1986) |
| Point-and-Permute | Select bits for row ordering | Beaver-Micali-Rogaway (STOC 1990) |
| GRR3 | 3 ciphertexts per gate | Naor-Pinkas-Sumner (1999) |
| Free-XOR | 0 ciphertexts for XOR gates | Kolesnikov-Schneider (ICALP 2008) |
| Half-Gates | 2 ciphertexts per AND gate | Zahur-Rosulek-Evans (Eurocrypt 2015) |
| Base OT | DH-based 1-out-of-2 OT | Naor-Pinkas (2001) |
| OT Extension | k ? n OTs via matrix transpose | IKNP (2003) |

## Canonical Problems

- **Millionaire's Problem**: Who is richer? c_create_millionaire(n)
- **Private Set Intersection**: Element-wise equality c_create_psi(set, bits)
- **Secure Auction**: Max bid finding c_create_auction(bidders, bits)

## Nine-School Course Mapping

| School | Course | Topic |
|--------|--------|-------|
| Stanford | CS355 Advanced Cryptography | Garbled circuits, optimization techniques |
| MIT | 6.875 Cryptography | Yao's protocol, semi-honest security |
| Berkeley | CS276 Cryptography | GC foundations, OT for MPC |
| Princeton | COS 551 Advanced Complexity | Circuits for secure computation |
| CMU | 15-855 Graduate Complexity | Circuit complexity, gate costs |
| Cambridge | Part II Complexity Theory | Circuit families, DAG |
| Oxford | Adv Cryptography | OT completeness, GC foundations |
| ETH | Logic & Computation | Formula-to-circuit compilation |

## Quick Start

`ash
make test      # Run all 30 tests
make examples  # Run demo examples
make clean     # Clean build artifacts
`

## Directory Structure

`
mini-garbled-circuits-yao/
  Makefile
  README.md                       <-- this file
  include/                        (6 headers, 936 lines)
    wire_label.h                  Wire labels and select bits
    boolean_circuit.h             Boolean circuit DAG
    crypto_primitives.h           ToyCipher, PRG, PRF, hash
    garbled_gate.h                Gate garbling (5 modes)
    garbled_circuit.h             Full GC protocol
    oblivious_transfer.h          1-out-of-2 OT
  src/                            (6 implementations, 3324 lines)
    wire_label.c                  Label generation, XOR, PnP
    crypto_primitives.c           SPN cipher, PRG, D-M PRF
    boolean_circuit.c             Circuit construction + eval
    garbled_gate.c                Gate encryption/evaluation
    garbled_circuit.c             Protocol construction + execution
    oblivious_transfer.c          Base OT + IKNP extension
  tests/
    test_garbled_circuit.c        30 test cases, all pass
  examples/
    millionaire_example.c         Millionaire's Problem demo
    circuit_demo.c                Circuit construction demo
    gc_protocol_demo.c            Full protocol walkthrough
  docs/
    knowledge-graph.md            L1-L9 knowledge coverage
    coverage-report.md            Per-level status
    gap-report.md                 Missing items
    course-alignment.md           Nine-school mapping
    course-tree.md                Dependency graph
`

## References

- Yao (FOCS 1982/1986) ? Original garbled circuit protocol
- Bellare-Hoang-Rogaway (CCS 2012) ? Foundations of garbling schemes
- Lindell-Pinkas (J. Cryptology 2009) ? Detailed security proof
- Kolesnikov-Schneider (ICALP 2008) ? Free-XOR optimization
- Zahur-Rosulek-Evans (Eurocrypt 2015) ? Half-Gates
- Ishai-Kilian-Nissim-Petrank (2003) ? OT Extension
