# Knowledge Graph -- mini-secret-sharing-shamir

## L1: Definitions
| Term | Definition | Location |
|------|-----------|----------|
| Secret Sharing | Distribute secret S among n, any t can reconstruct | shamir.h |
| Dealer | Entity creating and distributing shares | shamir.h |
| Share | Point (x, f(x)) on secret polynomial | shamir.h |
| Threshold t | Minimum shares needed for reconstruction | shamir.h |
| Access Structure | Collection of qualified subsets (monotone) | threshold.h |
| Qualified Set | Subset that can reconstruct secret | threshold.h |
| Perfect Secrecy | t-1 shares reveal zero information | shamir.h |
| GF(p) | Finite field with p elements (p prime) | gf_poly.h |
| Polynomial Ring | GF(p)[x] with coefficient arithmetic | gf_poly.h |

## L2: Core Concepts
| Concept | Description | Location |
|---------|-------------|----------|
| Polynomial sharing | Secret = f(0), shares = f(i) for i=1..n | shamir.c |
| Lagrange reconstruction | Recover f(0) from t points | lagrange.c |
| Information-theoretic security | Unconditional, no computational assumptions | shamir.c |
| Modular arithmetic | + - * / over GF(p) | gf_poly.c |
| Horner evaluation | O(deg) polynomial evaluation | gf_poly.c |
| Monotone access structures | Superset of qualified set is qualified | threshold.c |
| Linear Secret Sharing (LSSS) | Matrix-based sharing formulation | threshold.c |
| Barycentric interpolation | O(t) evaluation after O(t^2) precompute | lagrange.c |

## L3: Mathematical Structures
| Structure | Implementation | Location |
|-----------|---------------|----------|
| GF(p) field | uint64_t arithmetic modulo prime p | gf_poly.h/c |
| Polynomial ring GF(p)[x] | Coefficient array with degree | gf_poly.h/c |
| Barrett reduction | Precomputed mu for fast mod reduction | gf_poly.c |
| Montgomery form | aR mod p for fast modular multiplication | gf_poly.c |
| Vandermonde matrix | LSSS share-generating matrix M[i][j]=x_i^j | threshold.c |
| Subproduct tree | Binary tree for fast multipoint evaluation | lagrange.h/c |

## L4: Fundamental Theorems
| Theorem | Statement | Verified |
|---------|-----------|----------|
| Shamir Theorem (1979) | (t,n)-threshold achieves perfect secrecy | shamir.c |
| Lagrange Interpolation | Unique deg<t polynomial through t points | lagrange.c |
| KGH Lower Bound (1983) | |share| >= |secret| for perfect schemes | shamir.c |
| Fermat's Little Theorem | a^{p-1} = 1 (mod p) for a != 0 | gf_poly.c |
| Euler's Criterion | (a|p) = a^{(p-1)/2} (mod p) | gf_poly.c |
| Bezout Identity (poly) | Exists s,t: s*f + t*g = gcd(f,g) | gf_poly.c |
| Division Algorithm | f = q*g + r, deg(r) < deg(g) | gf_poly.c |
| CRT for Polynomials | f = r_i (mod m_i) for coprime m_i | gf_poly.c |
| INS Theorem (1987) | General access structure realizable | threshold.c |

## L5: Algorithms
| Algorithm | Complexity | Location |
|-----------|-----------|----------|
| Shamir Deal | O(n*t) | shamir.c |
| Shamir Reconstruct | O(t^2) using Lagrange | shamir.c |
| Miller-Rabin (deterministic <2^64) | O(log^3 n) | gf_poly.c |
| Tonelli-Shanks sqrt | O(log^2 p) | gf_poly.c |
| Extended Euclidean (integer) | O(log p) | gf_poly.c |
| Extended Euclidean (polynomial) | O(deg(f)*deg(g)) | gf_poly.c |
| Barrett reduction | O(1) per reduction | gf_poly.c |
| Montgomery multiplication (CIOS) | O(1) per mul | gf_poly.c |
| Barycentric evaluation | O(t) after O(t^2) precompute | lagrange.c |
| Newton divided differences | O(t^2) compute, O(t) eval | lagrange.c |
| Hermite interpolation | O(n^2) | lagrange.c |
| Subproduct tree / fast multipoint | O(n log^2 n) | lagrange.c |
| INS deal | O(n * |min_sets|) | threshold.c |
| LSSS deal/reconstruct | O(n*e) | threshold.c |

## L6: Canonical Problems
| Problem | Description | Implementation |
|---------|-------------|---------------|
| SECRET-SHARING | Split secret among n parties, t needed to reconstruct | shamir.c |
| POLY-RECONSTRUCTION | Recover polynomial from evaluation points | lagrange.c |
| ACCESS-STRUCTURE-REALIZATION | Build sharing scheme for general access structure | threshold.c |

## L7: Applications
| Application | Description |
|-------------|-------------|
| Secure Multi-Party Computation (MPC) | Foundation for multi-party protocols |
| Distributed Key Management | Split cryptographic keys across servers |
| Secure Storage | Redundant secure data storage (data centers) |
| Threshold Cryptography | RSA/DSA signing requires t of n parties |

## L8: Advanced Topics
| Topic | Description |
|-------|-------------|
| Verifiable Secret Sharing (VSS) | Participants can verify share correctness |
| Proactive Secret Sharing | Periodically refresh shares without changing secret |
| Reed-Solomon Error Correction | Detect and correct faulty shares |
| Monotone Span Programs | General LSSS from MSP characterization |

## L9: Research Frontiers
| Topic | Description |
|-------|-------------|
| Ramp Secret Sharing | Trade-off security vs share size |
| Multi-linear Secret Sharing | Shares over multiple fields |
| Quantum Secret Sharing | Information-theoretic security with quantum |
| Homomorphic Secret Sharing | Compute on shares without reconstructing |
