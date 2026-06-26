# Course Alignment — GMW · BGW · CCD Protocols

## Nine-School Curriculum Mapping

| School | Course | Relevant Topics | Module Coverage |
|--------|--------|----------------|-----------------|
| **MIT** | 6.876 Advanced Cryptography | MPC foundations, GMW, BGW, composition | GMW + BGW implementation |
| **Stanford** | CS355 Advanced Cryptography | Secret sharing, OT, ZK, MPC | All sharing schemes, OT, Σ-protocols |
| **Berkeley** | CS276 Cryptography | GMW, BGW, CDN compiler | All three protocols |
| **CMU** | 15-855 Graduate Complexity | Interactive proofs, PCP, IP=PSPACE | Σ-protocols (related) |
| **Princeton** | COS 551 Advanced Complexity | Cryptography applications, MPC | Auction, PSI applications |
| **Caltech** | CS 151 Complexity Theory | Information-theoretic security | BGW info-theoretic security |
| **Cambridge** | Part III Advanced Crypto | MPC, fully homomorphic encryption | Preprocessing model (SPDZ) |
| **Oxford** | Advanced Security | Secret sharing, threshold crypto | Shamir, replicated, packed sharing |
| **ETH** | 263-4650 Advanced Complexity | Circuit complexity + crypto | Boolean/arithmetic circuit model |

## Textbook Alignment

| Textbook | Chapters | Coverage |
|----------|----------|----------|
| Goldreich, Foundations of Cryptography Vol II | §7.1-7.5 | GMW protocol, composability |
| Cramer, Damgård, Nielsen (2015) | §3, §5-6, §12 | All sharing, BGW, CCD |
| Lindell & Pinkas (2009) | Tutorial | GMW 2PC, cut-and-choose |
| Damgård et al. (CRYPTO 2012) | SPDZ | Preprocessing model |
| Shamir (CACM 1979) | Original | Secret sharing |
| Yao (FOCS 1982) | Original | Millionaires' problem |
| Ben-Or, Goldwasser, Wigderson (STOC 1988) | Original | BGW protocol |
| Goldreich, Micali, Wigderson (STOC 1987) | Original | GMW protocol |

## Protocol Timeline

```
1982 — Yao: Millionaires' Problem, Garbled Circuits
1987 — GMW: First general MPC (Boolean, XOR+OT)
1988 — BGW: Arithmetic MPC (Shamir, info-theoretic)
1991 — Beaver: Circuit Randomization (preprocessing)
2004 — PSI: Freedman-Nissim-Pinkas
2007 — Lindell-Pinkas: Cut-and-Choose 2PC
2009 — Bogetoft et al.: First industrial MPC (sugar beet auction)
2012 — SPDZ: Efficient malicious MPC via preprocessing
2013 — Half-Gates: Optimized garbled circuits (Zahur-Rosulek-Evans)
```
