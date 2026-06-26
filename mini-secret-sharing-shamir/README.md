# mini-secret-sharing-shamir

Shamir's (t,n)-Threshold Secret Sharing Scheme — Complete Implementation

## Module Status: COMPLETE

- **L1 Definitions**: Complete (10 definitions)
- **L2 Core Concepts**: Complete (8 concepts)
- **L3 Mathematical Structures**: Complete (6 structures)
- **L4 Fundamental Theorems**: Complete (9 theorems)
- **L5 Algorithms/Methods**: Complete (14 algorithms)
- **L6 Canonical Problems**: Complete (3 problems)
- **L7 Applications**: Complete (4 applications)
- **L8 Advanced Topics**: Partial (4/5 topics)
- **L9 Research Frontiers**: Partial (documented)
- **Score**: 16/18 (COMPLETE)
- **Line Count**: 3039 (include/ + src/)

## Core Definitions (L1)

| Term | Definition |
|------|-----------|
| Secret Sharing | Distribute secret S among n; any t can reconstruct |
| Dealer | Entity creating and distributing shares |
| Share | Point (x, f(x)) on the secret polynomial |
| Threshold (t) | Minimum shares needed for reconstruction |
| Access Structure | Collection of qualified subsets (monotone) |
| Perfect Secrecy | t-1 shares reveal zero information about secret |
| GF(p) | Finite field with p elements, p prime |
| Polynomial Ring | GF(p)[x]: polynomials with coefficients in GF(p) |

## Core Theorems (L4)

| Theorem | Formula / Statement |
|---------|-------------------|
| Shamir (1979) | (t,n)-threshold scheme achieves perfect secrecy: H(S | t-1 shares) = H(S) |
| Lagrange (1795) | Unique polynomial P(x) of degree < t through t distinct points over a field |
| KGH Lower Bound | |share_i| >= |secret| for any perfect secret sharing scheme |
| Fermat's Little Theorem | a^{p-1} = 1 (mod p), for prime p and a != 0 mod p |
| Euler's Criterion | (a|p) = a^{(p-1)/2} mod p, Legendre symbol |
| Polynomial Bezout | Exist s, t in F[x]: s*f + t*g = gcd(f,g) |
| Division Algorithm | f = q*g + r, deg(r) < deg(g), unique over field |
| CRT (Polynomials) | f = r_i (mod m_i), unique modulo prod(m_i) |
| INS Theorem (1987) | Any monotone access structure realizable via secret sharing |

## Core Algorithms (L5)

| Algorithm | Description | Complexity |
|-----------|-------------|-----------|
| Shamir Deal | Generate n shares of secret | O(n*t) |
| Shamir Reconstruct | Recover secret from t shares via Lagrange | O(t^2) |
| Miller-Rabin | Primality test (deterministic for n < 2^64) | O(log^3 n) |
| Tonelli-Shanks | Modular square root over GF(p) | O(log^2 p) |
| Extended Euclidean | Modular inverse (integer & polynomial) | O(log p) / O(deg^2) |
| Barrett Reduction | Modular reduction via multiply+shift | O(1) |
| Montgomery Mul | Fast modular multiplication (CIOS) | O(1) |
| Barycentric Eval | Lagrange evaluation in O(t) | O(t) after O(t^2) |
| Newton DD | Incremental interpolation | O(t^2) compute, O(t) eval |
| Hermite Interp | Interpolation with derivative constraints | O(n^2) |
| Subproduct Tree | Fast multipoint polynomial evaluation | O(n log^2 n) |
| INS Deal | Secret sharing for general access structure | O(n * N) |
| LSSS Deal/Reconstruct | Linear secret sharing operations | O(n*e) |

## Canonical Problems (L6)

- **SECRET-SHARING**: Split secret among n with threshold t (shamir.c)
- **POLY-RECONSTRUCTION**: Recover polynomial from evaluation points (lagrange.c)
- **ACCESS-STRUCTURE-REALIZATION**: Build sharing for any monotone structure (threshold.c)

## Build & Test

```
make          # Build libshamir.a
make test     # Run test suite (21 tests)
make examples # Build and run examples
make benches  # Run benchmarks
make demos    # Run demonstration
```

## Directory Structure

```
mini-secret-sharing-shamir/
  include/         4 headers (917 lines)
    gf_poly.h      GF(p) arithmetic & polynomial types
    lagrange.h     Lagrange interpolation methods
    shamir.h       Shamir secret sharing API
    threshold.h    Access structures & LSSS
  src/             4 sources (2122 lines)
    gf_poly.c      GF(p) field + polynomial operations
    lagrange.c     Lagrange, barycentric, Newton, Hermite
    shamir.c       Deal, reconstruct, verify, security
    threshold.c    Access structures, INS, LSSS
  tests/
    test_shamir.c  21 comprehensive tests
  examples/        3 end-to-end examples
  docs/            5 knowledge documents
  benches/         Performance benchmarks
  demos/           Interactive demonstration
```

## Nine-School Course Mapping

| School | Course | Aligned Content |
|--------|--------|----------------|
| MIT | 6.875 Adv Cryptography | Secret sharing, LSSS, MPC |
| Stanford | CS355 MPC | Shamir, Lagrange, threshold crypto |
| CMU | 15-855 Grad Complexity | Access structures, INS |
| Princeton | COS 551 Adv Complexity | KGH lower bound, perfect secrecy |
| Caltech | CS 151 Complexity Theory | GF(p) arithmetic, information theory |
| Cambridge | Part II/III Complexity | Polynomial interpolation, algebraic methods |
| Oxford | Adv Complexity Theory | Quantum-resistant cryptography |
| ETH | 263-4650 Adv Complexity | Span programs, LSSS |
| Berkeley | CS278 Computational Complexity | Reed-Solomon, error correction |

## Reference

- Shamir, A. (1979) "How to Share a Secret." CACM 22(11):612-613
- Blakley, G.R. (1979) "Safeguarding Cryptographic Keys." NCC 48:313-317
- Karnin, Greene, Hellman (1983) "On Secret Sharing Systems." IEEE IT 29(1):35-41
- Karchmer & Wigderson (1993) "On Span Programs." STOC 1993
- Beimel, A. (1996) "Secure Schemes for Secret Sharing and Key Distribution"
- Berrut & Trefethen (2004) "Barycentric Lagrange Interpolation." SIAM Review
