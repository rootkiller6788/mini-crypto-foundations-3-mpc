# Course Tree ? Garbled Circuits (Yao)

## Dependency Graph
`
Boolean Circuits (DAG, gates)
    |
    v
Wire Labels (random keys, select bits)
    |
    v
Crypto Primitives (PRG, PRF, hash)
    |
    v
Garbled Gates (encryption, table formats)
    +--- Classic (4 rows)
    +--- Point-and-Permute
    +--- GRR3
    +--- Free-XOR
    +--- Half-Gates
    |
    v
Oblivious Transfer (1-out-of-2)
    +--- Base OT
    +--- OT Extension
    |
    v
Garbled Circuit Protocol
    +--- Construction (Garbler)
    +--- Evaluation (Evaluator)
    +--- Output Decoding
    |
    v
Applications
    +--- Millionaire's Problem
    +--- Private Set Intersection
    +--- Secure Auction
`

## Prerequisites
- Basic cryptography: symmetric encryption, hash functions
- Boolean logic: AND, XOR, NOT gates
- Graph theory: DAG, topological sorting
- Complexity theory: circuit model of computation

## Next Topics
- Cut-and-choose for malicious security
- Garbled RAM (persistent memory for GC)
- Authenticated garbling (authenticity + privacy)
- Multi-party garbled circuits (BMR protocol)
- Homomorphic encryption (alternative to GC)
