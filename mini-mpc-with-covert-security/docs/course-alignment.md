# Course Alignment — Mini-MPC-with-Covert-Security

## Nine-School Curriculum Mapping

### MIT
- **6.876 Advanced Cryptography**: Yao's garbled circuits, secure 2PC, OT
- **6.857 Network & Computer Security**: Commitment schemes, cut-and-choose
- This module covers: Garbled circuits (§3), OT (§4), Commitments (§5), Cut-and-choose (§6)

### Stanford
- **CS355 Advanced Cryptography**: Secret sharing, MPC, covert adversaries
- **CS359 Research in Cryptography**: OT extension, efficient MPC
- This module covers: Secret sharing (§2), MPC (§3-5), OT extension (§3), Covert model (§4)

### Berkeley
- **CS276 Cryptography**: MPC foundations, secret sharing, OT
- **CS294 Secure Computation**: Cut-and-choose, covert security, PSI
- This module covers: Shamir (§2), Bellare-Micali OT (§3), Covert (§4), PSI example

### CMU
- **15-455 Undergraduate Complexity**: NPC reductions, circuit model
- **15-855 Graduate Complexity**: Advanced MPC, zero-knowledge
- This module covers: Circuit model (§4), MPC fundamentals (§1-6)

### Princeton
- **COS 522 Computational Complexity**: MPC, cryptography applications
- **COS 551 Advanced Complexity**: Covert security model
- This module covers: Covert security (§1,4), Cut-and-choose analysis (§4), Rational adversary (§4)

### Caltech
- **CS 151 Complexity Theory**: Circuit complexity foundations
- **CS 154 Limits of Computation**: Cryptography via complexity
- This module covers: Boolean circuits (§4), cryptographic assumptions (§2-3)

### Cambridge
- **Part II Complexity Theory**: Basics of secret sharing and MPC
- **Part III Advanced Cryptography**: Covert adversaries, OT extension
- This module covers: SSS (§2), Covert model (§4), IKNP OT (§3)

### Oxford
- **Computational Complexity**: MPC and cryptographic protocols
- **Advanced Security**: Cut-and-choose, covert security economics
- This module covers: Covert model (§1,4), Deterrence economics (§4)

### ETH
- **263-4650 Advanced Complexity**: Cryptographic complexity
- **252-0400 Logic & Computation**: Boolean circuits, circuit model
- This module covers: Boolean circuit DAG (§4), Shamir sharing (§2)

## Chapter Mapping to Textbooks

| Textbook | Chapters | Module Coverage |
|----------|----------|-----------------|
| Goldreich, Foundations of Cryptography Vol. 2 | §7 (MPC), §4 (Commitments) | Full |
| Lindell & Pinkas, JoC 2009 | Cut-and-Choose 2PC | Full |
| Aumann & Lindell, TCC 2007 | Covert Security Model | Full |
| Cramer, Damgård, Nielsen (CDN 2015) | §3-5 (Secret Sharing, MPC) | Shamir, additive, homomorphic |
| Yao, FOCS 1986 | Garbled Circuits | Full (AES-based impl) |
| Bellare & Micali, CRYPTO 1989 | OT Protocol | BM-OT implementation |
| Ishai et al., CRYPTO 2003 | OT Extension | IKNP OT Extension |
| Kolesnikov & Schneider, ICALP 2008 | Free-XOR | Free-XOR optimization |
| NIST FIPS 180-4 | SHA-256 Standard | Full (256 lines) |
| NIST FIPS 197 | AES Standard | Full (S-box, key schedule, rounds) |
| Pedersen, CRYPTO 1991 | Pedersen Commitment | Pedersen commitment |
| Shamir, CACM 1979 | Secret Sharing | Full (Lagrange interp) |
