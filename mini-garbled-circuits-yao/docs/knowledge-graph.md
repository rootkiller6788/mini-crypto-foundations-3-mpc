# Knowledge Graph ? Garbled Circuits (Yao)

## L1: Definitions
| Term | C Struct | Lean Definition | Status |
|------|----------|----------------|--------|
| WireLabel | WireLabel | - | Complete |
| WireLabelPair | WireLabelPair | - | Complete |
| WireEncoding | WireEncoding | - | Complete |
| BooleanGate | BooleanGate | - | Complete |
| BooleanCircuit | BooleanCircuit | - | Complete |
| GarbledTable | GarbledTable | - | Complete |
| GarbledRow | GarbledRow | - | Complete |
| Garbler | Garbler | - | Complete |
| Evaluator | Evaluator | - | Complete |
| OTSession | OTSession | - | Complete |
| OTMessagePair | OTMessagePair | - | Complete |

## L2: Core Concepts
- Two-party secure computation (semi-honest model): gc_run_protocol()
- Garbled circuit construction: gc_garbler_create(), gc_generate_wire_labels(), gc_garble_all_gates()
- Garbled circuit evaluation: gc_evaluator_create(), gc_evaluate()
- Circuit DAG evaluation: c_evaluate()
- Label-based computation: Wire labels carry computation without revealing values

## L3: Mathematical Structures
- Boolean circuit as DAG: BooleanCircuit struct
- GF(2^8) arithmetic for cipher: gf256_mul2()
- GF(2^128) doubling for half-gates: wl_double()
- SPN cipher structure (4-round ToyCipher): sub_bytes(), shift_rows(), mix_columns()
- Davies-Meyer PRF: prf_davies_meyer()
- CTR-mode PRG: prg_generate()

## L4: Fundamental Laws
- **Correctness**: Garbled circuit evaluation produces same result as direct circuit evaluation (tested via gc_verify_correctness())
- **Privacy (Garbler)**: Evaluator learns only its output labels; garbler's input labels are random strings
- **Privacy (Evaluator)**: Garbler learns nothing; OT ensures receiver privacy
- **Simulatability**: Evaluator's view is simulatable given only output (semi-honest security)

## L5: Algorithms/Methods
- Yao's Classic Garbling (4 rows): gg_garble_classic()
- Point-and-Permute (BMR 1990): gg_garble_point_permute()
- GRR3 Row Reduction (NPS 1999): gg_garble_grr3()
- Free-XOR (KS 2008): gg_garble_free_xor()
- Half-Gates (ZRE 2015): gg_garble_half_gates()
- Naor-Pinkas Base OT: ot_base_sender_msg(), ot_base_receiver_choice()
- IKNP OT Extension: ot_extend_execute()
- Circuit optimization (constant folding): c_optimize()

## L6: Canonical Problems
- Millionaire's Problem: c_create_millionaire()
- Private Set Intersection: c_create_psi()
- Secure Auction (max finding): c_create_auction()

## L7: Applications
- Secure 2-party computation: gc_run_protocol()
- OT-based input transfer: ot_prepare_wire_labels()
- Formula-to-circuit compilation: c_from_formula(), c_from_arithmetic_formula()

## L8: Advanced Topics
- Correlation-robust hash: cp_hash_cr(), cp_hash_cr_xor(), cp_hash_circular()
- Circular correlation robustness (half-gates security): cp_hash_circular()
- NAND basis conversion: c_to_nand_basis()
- Table format conversion: gg_convert_to_pnp()

## L9: Research Frontiers
- Half-Gates optimization (ZRE 2015) ? simplified implementation
- OT Extension (IKNP 2003) ? matrix transpose trick simulation
